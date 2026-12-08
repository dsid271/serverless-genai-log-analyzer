"""Spark Structured Streaming job for high-volume logs.

  Kafka (logs-raw) -> format profile -> rule redaction (+ learned entities) -> pattern id
    -> Delta Lake, partitioned by date and source              (query "logs")
  Delta stream -> per-source error counts in event-time windows with a watermark
    -> windows above the source's baseline (spark/baseline.py) go to Kafka
       (incident-candidates)                                                 (query "spikes")
  Delta stream -> per-source p95 of duration_ms in the same windows, judged against the
    source's own p95 baseline -> Kafka (incident-candidates, kind latency_spike)   (query "latency")

The API consumes incident-candidates with the `spark_candidates` connector.
Run: python -m spark.streaming_job   (needs Java 17+; see the `spark` target of dockerfile)
"""
from __future__ import annotations

import json
import logging
import os

from spark.baseline import SpikeBaseline
from spark.transform import COLUMNS, process_frames

logger = logging.getLogger("spark.streaming_job")


def _env(name: str, default: str) -> str:
    return os.getenv(name) or default


def build_session():
    import pyspark
    from pyspark.sql import SparkSession

    scala = _env("SPARK_SCALA_VERSION", "2.13")
    packages = [
        f"org.apache.spark:spark-sql-kafka-0-10_{scala}:{pyspark.__version__}",
        f"io.delta:delta-spark_{scala}:{_env('DELTA_SPARK_VERSION', '4.0.0')}",
    ]
    return (
        SparkSession.builder.appName("log-analyzer-stream")
        .master(_env("SPARK_MASTER", "local[*]"))
        .config("spark.jars.packages", ",".join(packages))
        .config("spark.jars.ivy", _env("SPARK_IVY_DIR", os.path.expanduser("~/.ivy2")))
        .config("spark.sql.extensions", "io.delta.sql.DeltaSparkSessionExtension")
        .config("spark.sql.catalog.spark_catalog", "org.apache.spark.sql.delta.catalog.DeltaCatalog")
        .config("spark.sql.shuffle.partitions", _env("SPARK_SHUFFLE_PARTITIONS", "8"))
        .config("spark.sql.session.timeZone", "UTC")
        .getOrCreate()
    )


def processed_schema():
    from pyspark.sql.types import StructType, _parse_datatype_string

    schema = StructType()
    for name, kind in COLUMNS.items():
        schema = schema.add(name, _parse_datatype_string(kind))
    return schema


def normalized_logs(spark, bootstrap: str):
    from pyspark.sql import functions as F

    raw = (
        spark.readStream.format("kafka")
        .option("kafka.bootstrap.servers", bootstrap)
        .option("subscribe", _env("SPARK_LOG_TOPIC", _env("LOG_TOPIC", "logs-raw")))
        .option("startingOffsets", _env("SPARK_STARTING_OFFSETS", "latest"))
        .option("maxOffsetsPerTrigger", _env("SPARK_MAX_OFFSETS_PER_TRIGGER", "200000"))
        # Split Kafka partitions into more tasks so redaction uses every core.
        .option("minPartitions", _env("SPARK_KAFKA_MIN_PARTITIONS", str(spark.sparkContext.defaultParallelism)))
        .option("failOnDataLoss", "false")
        .load()
    )
    logs = raw.select("value", F.col("timestamp").alias("kafka_ts")).mapInPandas(
        process_frames, schema=processed_schema())
    return (
        logs.withColumn("event_time", F.coalesce(F.try_to_timestamp("timestamp"), F.col("kafka_ts")))
        .withColumn("date", F.to_date("event_time"))
        .drop("kafka_ts")
    )


def _who_aggs():
    """Sessions and actors seen in a window (same caps as core.triage). Spark has no per-actor
    counts here, so actors carry no `count`."""
    from pyspark.sql import functions as F

    actor = F.when(F.col("actor_id").isNotNull(),
                   F.struct(F.col("actor_id").alias("actor_id"), F.col("actor_type").alias("actor_type")))
    return [
        F.slice(F.collect_set("session_id"), 1, 50).alias("session_ids"),
        F.slice(F.collect_set(actor), 1, 20).alias("actors"),
    ]


def _actor_dicts(actors) -> list:
    return [{"actor_id": a["actor_id"], "actor_type": a["actor_type"]} for a in (actors or []) if a["actor_id"]]


def window_counts(logs, window: str, watermark: str):
    """Per-source error counts per event-time window (all windows; the baseline filters)."""
    from pyspark.sql import functions as F

    return (
        logs.filter(F.col("is_error"))
        .withWatermark("event_time", watermark)
        .groupBy(F.window("event_time", window).alias("w"), F.col("source"))
        .agg(
            F.count(F.lit(1)).alias("count"),
            F.sum(F.when(F.col("severity") == "CRITICAL", 1).otherwise(0)).alias("critical_count"),
            F.max(F.col("contains_pii").cast("int")).alias("pii"),
            F.approx_count_distinct("pattern_id").alias("patterns"),
            F.first("message", ignorenulls=True).alias("sample"),
            # Same cap as core.triage.MAX_TRACE_IDS.
            F.slice(F.collect_set("trace_id"), 1, 50).alias("trace_ids"),
            *_who_aggs(),
        )
        .select("source", F.unix_timestamp("w.start").alias("start"), F.unix_timestamp("w.end").alias("end"),
                "count", "critical_count", "pii", "patterns", "sample", "trace_ids", "session_ids", "actors")
    )


def window_latency(logs, window: str, watermark: str):
    """Per-source latency percentiles of every log (not only errors) that carries duration_ms."""
    from pyspark.sql import functions as F

    q = F.percentile_approx("duration_ms", [0.5, 0.95, 0.99], 10000)
    return (
        logs.filter(F.col("duration_ms").isNotNull())
        .withWatermark("event_time", watermark)
        .groupBy(F.window("event_time", window).alias("w"), F.col("source"))
        .agg(
            F.count(F.lit(1)).alias("n"),
            q.alias("q"),
            F.max("duration_ms").alias("max_ms"),
            F.max_by("message", "duration_ms").alias("sample"),
            F.slice(F.collect_set("trace_id"), 1, 50).alias("trace_ids"),
            *_who_aggs(),
        )
        .select("source", F.unix_timestamp("w.start").alias("start"), F.unix_timestamp("w.end").alias("end"),
                "n", F.col("q")[0].alias("p50_ms"), F.col("q")[1].alias("p95_ms"), F.col("q")[2].alias("p99_ms"),
                "max_ms", "sample", "trace_ids", "session_ids", "actors")
    )


def _iso(epoch: float) -> str:
    import datetime as dt

    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def candidate_payload(row: dict) -> dict:
    return {
        "source": row["source"],
        "window_start": _iso(row["start"]),
        "window_end": _iso(row["end"]),
        "count": int(row["count"]),
        "critical_count": int(row.get("critical_count") or 0),
        "contains_pii": row.get("pii") == 1,
        "patterns": row.get("patterns"),
        "sample": row.get("sample"),
        "trace_ids": list(row.get("trace_ids") or []),
        "session_ids": list(row.get("session_ids") or []),
        "actors": _actor_dicts(row.get("actors")),
        "threshold": row["threshold"],
        "baseline": row["baseline"],
        "reason": row["reason"],
    }


def _ms(value) -> float | None:
    return None if value is None else round(float(value), 2)


def latency_payload(row: dict) -> dict:
    return {
        "kind": "latency_spike",
        "source": row["source"],
        "window_start": _iso(row["start"]),
        "window_end": _iso(row["end"]),
        "count": int(row["n"]),
        "p50_ms": _ms(row.get("p50_ms")),
        "p95_ms": _ms(row["p95_ms"]),
        "p99_ms": _ms(row.get("p99_ms")),
        "max_ms": _ms(row.get("max_ms")),
        "sample": row.get("sample"),
        "trace_ids": list(row.get("trace_ids") or []),
        "session_ids": list(row.get("session_ids") or []),
        "actors": _actor_dicts(row.get("actors")),
        "threshold": row["threshold"],
        "baseline": row["baseline"],
        "reason": row["reason"],
    }


def select_latency_rows(rows: list, min_samples: int) -> list:
    """Windows with too few requests give a noisy p95; they neither alert nor join the baseline."""
    return [r for r in rows if r.get("p95_ms") is not None and int(r.get("n") or 0) >= min_samples]


def spike_publisher(baseline: SpikeBaseline, bootstrap: str, topic: str,
                    payload=candidate_payload, select=None):
    """foreachBatch function: updated windows -> baseline check -> Kafka."""
    def publish(batch_df, batch_id: int) -> None:
        rows = [r.asDict() for r in batch_df.collect()]
        if select is not None:
            rows = select(rows)
        spikes = baseline.evaluate(rows) if rows else []
        if not spikes:
            return
        records = [(s["source"], json.dumps(payload(s))) for s in spikes]
        (batch_df.sparkSession.createDataFrame(records, "key string, value string")
         .write.format("kafka").option("kafka.bootstrap.servers", bootstrap)
         .option("topic", topic).save())
        logger.info("batch %s: published %d candidate(s) to %s", batch_id, len(spikes), topic)
    return publish


def _ensure_table(spark, path: str) -> None:
    """The spikes query streams from the Delta table, so it must exist (with every column
    in COLUMNS) before data arrives. Columns added to COLUMNS later are added in place."""
    fields = [f for f in processed_schema().fields if f.name != "kafka_ts"]
    if os.path.isdir(os.path.join(path, "_delta_log")):
        existing = set(spark.read.format("delta").load(path).columns)
        missing = [f for f in fields if f.name not in existing]
        if missing:
            cols = ", ".join(f"{f.name} {f.dataType.simpleString()}" for f in missing)
            spark.sql(f"ALTER TABLE delta.`{path}` ADD COLUMNS ({cols})")
        return
    from pyspark.sql.types import DateType, StructField, StructType, TimestampType

    schema = StructType(fields + [StructField("event_time", TimestampType()), StructField("date", DateType())])
    spark.createDataFrame([], schema).write.format("delta").partitionBy("date", "source").save(path)


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    bootstrap = _env("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    delta_path = _env("SPARK_DELTA_PATH", "./data/delta-lake/logs_stream")
    checkpoints = _env("SPARK_CHECKPOINT_DIR", "./data/spark-checkpoints")
    trigger = _env("SPARK_TRIGGER", "10 seconds")

    spark = build_session()
    spark.sparkContext.setLogLevel(_env("SPARK_LOG_LEVEL", "WARN"))
    _ensure_table(spark, delta_path)

    (normalized_logs(spark, bootstrap).writeStream.queryName("logs").format("delta")
     .outputMode("append").partitionBy("date", "source")
     .option("checkpointLocation", os.path.join(checkpoints, "logs"))
     .trigger(processingTime=trigger).start(delta_path))

    window = _env("SPARK_SPIKE_WINDOW", "60 seconds")
    watermark = _env("SPARK_WATERMARK", "2 minutes")
    candidates_topic = _env("SPARK_CANDIDATES_TOPIC", "incident-candidates")
    counts = window_counts(spark.readStream.format("delta").load(delta_path), window=window, watermark=watermark)
    baseline = SpikeBaseline.from_env(
        threshold=int(_env("SPARK_SPIKE_THRESHOLD", _env("ERROR_SPIKE_THRESHOLD", "20"))),
        state_path=os.path.join(checkpoints, "baseline.json"),
    )
    # "update" hands over a window each time its count changes, so it can alert as soon as it
    # crosses; the baseline publishes each (source, window) once.
    (counts.writeStream.queryName("spikes")
     .outputMode(_env("SPARK_SPIKE_OUTPUT_MODE", "update"))
     .foreachBatch(spike_publisher(baseline, bootstrap, candidates_topic))
     .option("checkpointLocation", os.path.join(checkpoints, "spikes"))
     .trigger(processingTime=trigger).start())

    if _env("SPARK_LATENCY_ENABLED", "true").lower() in ("1", "true", "yes"):
        latency_baseline = SpikeBaseline(
            threshold=float(_env("SPARK_LATENCY_THRESHOLD_MS", "1000")),
            factor=float(_env("SPARK_LATENCY_FACTOR", "2.0")),
            min_count=float(_env("SPARK_LATENCY_MIN_MS", "200")),
            alpha=float(_env("SPARK_LATENCY_ALPHA", "0.2")),
            warmup=int(_env("SPARK_LATENCY_WARMUP", "5")),
            state_path=os.path.join(checkpoints, "latency_baseline.json"),
            value_key="p95_ms", fill_gaps=False,
        )
        min_samples = int(_env("SPARK_LATENCY_MIN_SAMPLES", "20"))
        (window_latency(spark.readStream.format("delta").load(delta_path), window=window, watermark=watermark)
         .writeStream.queryName("latency")
         .outputMode(_env("SPARK_SPIKE_OUTPUT_MODE", "update"))
         .foreachBatch(spike_publisher(latency_baseline, bootstrap, candidates_topic, payload=latency_payload,
                                       select=lambda rows: select_latency_rows(rows, min_samples)))
         .option("checkpointLocation", os.path.join(checkpoints, "latency"))
         .trigger(processingTime=trigger).start())

    logger.info("Streaming %s -> %s; spikes -> Kafka", bootstrap, delta_path)
    spark.streams.awaitAnyTermination()


if __name__ == "__main__":
    main()
