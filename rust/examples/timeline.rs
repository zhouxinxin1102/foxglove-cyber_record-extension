//! Inspect an indexed playback axis before integrating it into a player.
//! Example: cargo run --example timeline -- --axis measured --measured /camera 1.2 varint-ns file.record

use cyberrecord::{
    record::read_record_metadata,
    timeline::{
        MissingTime, ScalarEncoding, TimeAxis, TimeUnit, TimelineIndex, TimestampRule,
        TimestampRules,
    },
};
use std::{collections::HashSet, env, fs::File};

fn path(value: &str) -> Result<Vec<u32>, Box<dyn std::error::Error>> {
    let path: Vec<u32> = value.split('.').map(str::parse).collect::<Result<_, _>>()?;
    if path.is_empty() || path.len() > 32 || path.iter().any(|&v| v == 0 || v > 0x1fff_ffff) {
        return Err("invalid protobuf field-number path".into());
    }
    Ok(path)
}

fn rule(value: &str, encoding: &str) -> Result<TimestampRule, Box<dyn std::error::Error>> {
    if encoding == "seconds-nanos" {
        let (seconds, nanos) = value
            .split_once(':')
            .ok_or("expected seconds.path:nanos.path")?;
        return Ok(TimestampRule::SecondsNanos {
            seconds: path(seconds)?,
            nanos: path(nanos)?,
        });
    }
    let encoding = match encoding {
        "double-s" => ScalarEncoding::Float64Seconds,
        "float-s" => ScalarEncoding::Float32Seconds,
        other => {
            let (wire, unit) = other.split_once('-').ok_or("expected wire-unit encoding")?;
            let unit = match unit {
                "ns" => TimeUnit::Nanoseconds,
                "us" => TimeUnit::Microseconds,
                "ms" => TimeUnit::Milliseconds,
                "s" => TimeUnit::Seconds,
                _ => return Err("unit must be ns/us/ms/s".into()),
            };
            match wire {
                "varint" => ScalarEncoding::Varint(unit),
                "fixed32" => ScalarEncoding::Fixed32(unit),
                "fixed64" => ScalarEncoding::Fixed64(unit),
                _ => return Err("wire must be varint/fixed32/fixed64".into()),
            }
        }
    };
    Ok(TimestampRule::Scalar {
        path: path(value)?,
        encoding,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let mut rules = TimestampRules::default();
    let mut axis = TimeAxis::Recorded;
    let mut missing = MissingTime::UseRecorded;
    let mut limit = 20;
    let mut seek = None;
    let mut steps = Vec::new();
    let mut paths = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--axis" => {
                axis = match args.next().as_deref() {
                    Some("recorded") => TimeAxis::Recorded,
                    Some("measured") => TimeAxis::Measured,
                    Some("published") => TimeAxis::Published,
                    _ => return Err("axis must be recorded/measured/published".into()),
                }
            }
            "--missing" => {
                missing = match args.next().as_deref() {
                    Some("recorded") => MissingTime::UseRecorded,
                    Some("exclude") => MissingTime::Exclude,
                    _ => return Err("missing must be recorded/exclude".into()),
                }
            }
            "--measured" | "--published" => {
                let topic = args.next().ok_or("expected topic")?;
                let field = args.next().ok_or("expected field-number path")?;
                let encoding = args.next().ok_or("expected encoding")?;
                let rule = rule(&field, &encoding)?;
                let dest = rules.by_topic.entry(topic).or_default();
                if arg == "--measured" {
                    dest.measured = Some(rule);
                } else {
                    dest.published = Some(rule);
                }
            }
            "--limit" => limit = args.next().ok_or("expected row count")?.parse()?,
            "--seek-ns" => seek = Some(args.next().ok_or("expected nanoseconds")?.parse()?),
            "--step" => {
                let topic = args.next().ok_or("expected step topic")?;
                let time: u64 = args.next().ok_or("expected current nanoseconds")?.parse()?;
                steps.push((topic, time));
            }
            "--help" => {
                println!(
                    "Usage: timeline [--axis recorded|measured|published] [--missing recorded|exclude]\n  [--measured TOPIC FIELD_PATH ENCODING] [--published TOPIC FIELD_PATH ENCODING]\n  [--limit N] [--seek-ns N] [--step TOPIC TIME_NS] FILE.record ...\nEncodings: varint-ns, fixed32-ms, fixed64-ns, double-s, float-s, seconds-nanos (path:path)."
                );
                return Ok(());
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option: {arg}").into()),
            _ => paths.push(arg),
        }
    }
    if paths.is_empty() {
        return Err("at least one Record file required; use --help".into());
    }
    let mut readers: Vec<File> = paths.iter().map(File::open).collect::<Result<_, _>>()?;
    let records = readers
        .iter_mut()
        .map(read_record_metadata)
        .collect::<Result<Vec<_>, _>>()?;
    let index = TimelineIndex::build(&mut readers, &records, &mut rules, || false)?;
    let view = index.view(axis, missing);
    println!(
        "axis={axis:?}, missing={missing:?}, indexed={}, bounds={:?}",
        index.entries().len(),
        view.bounds()
    );
    for (id, topic) in index.topics().iter().enumerate() {
        println!("{topic}: {:?}", index.stats(id).unwrap());
    }
    let print = |item: cyberrecord::timeline::TimedMessage<'_>| {
        let m = item.message;
        println!(
            "{} {} recorded={} measured={:?} published={:?} file={} offset={} bytes={}",
            item.playback_time,
            index.topics()[m.topic_id],
            m.recorded,
            m.measured,
            m.published,
            m.file_index,
            m.payload_offset,
            m.payload_len
        );
    };
    for item in view.range(0, u64::MAX, None).take(limit) {
        print(item);
    }
    if let Some(target) = seek {
        println!("backfill <= {target}:");
        for item in view.backfill(target, &(0..index.topics().len()).collect::<HashSet<_>>()) {
            print(item);
        }
    }
    for (topic, current) in steps {
        let id = index
            .topic_id(&topic)
            .ok_or_else(|| format!("unknown topic: {topic}"))?;
        let previous = view.previous_message_time(id, current);
        let next = view.next_message_time(id, current);
        println!("step {topic} at {current}: previous={previous:?} next={next:?}");
    }
    Ok(())
}
