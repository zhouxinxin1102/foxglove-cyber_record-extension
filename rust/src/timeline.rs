//! Optional, explicit multi-time playback index. Default Record initialization
//! stays metadata-only. Building this index scans chunk bodies once; the index
//! retains offsets, not business payloads, and is shared by all three time axes.

use std::{
    collections::{HashMap, HashSet},
    io::{Read, Seek, SeekFrom},
};

use crate::{
    protobuf::{Decoder, WIRE_FIXED32, WIRE_FIXED64, WIRE_LEN, WIRE_VARINT},
    record::{ChunkMessages, RecordError, RecordInfo},
};

/// All times are unsigned nanoseconds since the same epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeAxis {
    #[default]
    Recorded,
    Measured,
    Published,
}

/// Missing/invalid embedded timestamps are never silently presented as actual
/// measured/published timestamps. This controls their *position* on a view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MissingTime {
    #[default]
    UseRecorded,
    Exclude,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeUnit {
    Nanoseconds,
    Microseconds,
    Milliseconds,
    Seconds,
}

impl TimeUnit {
    fn multiplier(self) -> u64 {
        match self {
            Self::Nanoseconds => 1,
            Self::Microseconds => 1_000,
            Self::Milliseconds => 1_000_000,
            Self::Seconds => 1_000_000_000,
        }
    }
}

/// Configurable scalar encoding, deliberately not inferred from wire type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarEncoding {
    Varint(TimeUnit),
    Fixed32(TimeUnit),
    Fixed64(TimeUnit),
    Float32Seconds,
    Float64Seconds,
}

/// Field paths contain protobuf field numbers, not byte offsets. Each path
/// traverses singular embedded messages and selects one singular scalar.
/// The header can occur anywhere in the wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimestampRule {
    Scalar {
        path: Vec<u32>,
        encoding: ScalarEncoding,
    },
    /// E.g. google.protobuf.Timestamp: nested seconds and nanoseconds fields.
    /// A missing component is interpreted as protobuf default zero, but at
    /// least one component must be present. Negative/overflow values fail.
    SecondsNanos { seconds: Vec<u32>, nanos: Vec<u32> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractedTime {
    Unconfigured,
    Missing,
    Invalid,
    Value(u64),
}

impl ExtractedTime {
    pub fn value(self) -> Option<u64> {
        match self {
            Self::Value(value) => Some(value),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TopicTimeRules {
    pub measured: Option<TimestampRule>,
    pub published: Option<TimestampRule>,
}

/// Exact topic rules take precedence over message-type defaults. Nothing is
/// assumed about a proprietary header layout. A caller may instead implement
/// TimestampExtractor for a schema-specific or non-protobuf format.
#[derive(Debug, Clone, Default)]
pub struct TimestampRules {
    pub by_topic: HashMap<String, TopicTimeRules>,
    pub by_message_type: HashMap<String, TopicTimeRules>,
}

pub trait TimestampExtractor {
    fn extract(
        &mut self,
        topic: &str,
        message_type: Option<&str>,
        payload: &[u8],
    ) -> (ExtractedTime, ExtractedTime);
}

impl TimestampExtractor for TimestampRules {
    fn extract(
        &mut self,
        topic: &str,
        message_type: Option<&str>,
        payload: &[u8],
    ) -> (ExtractedTime, ExtractedTime) {
        let rules = self
            .by_topic
            .get(topic)
            .or_else(|| message_type.and_then(|ty| self.by_message_type.get(ty)));
        let apply = |rule: Option<&TimestampRule>| {
            rule.map_or(ExtractedTime::Unconfigured, |rule| rule.extract(payload))
        };
        match rules {
            Some(rules) => (
                apply(rules.measured.as_ref()),
                apply(rules.published.as_ref()),
            ),
            None => (ExtractedTime::Unconfigured, ExtractedTime::Unconfigured),
        }
    }
}

#[derive(Clone, Copy)]
enum WireScalar {
    Varint(u64),
    Fixed32(u32),
    Fixed64(u64),
}

/// Skip large length-delimited data in O(1) over a borrowed chunk. Reject
/// incompatible wire types/duplicate embedded messages rather than guessing
/// tricky protobuf merge/repeated-field semantics; scalar last-one-wins.
fn valid_path(path: &[u32]) -> bool {
    !path.is_empty()
        && path.len() <= 32
        && path.iter().all(|&field| field > 0 && field <= 0x1fff_ffff)
}

fn field_value(payload: &[u8], path: &[u32]) -> Result<Option<WireScalar>, ()> {
    let (&target, tail) = path.split_first().ok_or(())?;
    if target == 0 || target > 0x1fff_ffff || path.len() > 32 {
        return Err(());
    }
    let mut decoder = Decoder::new(payload);
    let mut result = None;
    let mut seen_nested = false;
    while !decoder.is_empty() {
        let (field, wire) = decoder.read_tag().map_err(|_| ())?;
        if field != target {
            decoder.skip(wire).map_err(|_| ())?;
            continue;
        }
        if !tail.is_empty() {
            if wire != WIRE_LEN || seen_nested {
                return Err(());
            }
            seen_nested = true;
            result = field_value(decoder.read_bytes().map_err(|_| ())?, tail)?;
        } else {
            result = Some(match wire {
                WIRE_VARINT => WireScalar::Varint(decoder.read_varint().map_err(|_| ())?),
                WIRE_FIXED32 => WireScalar::Fixed32(decoder.read_fixed32().map_err(|_| ())?),
                WIRE_FIXED64 => WireScalar::Fixed64(decoder.read_fixed64().map_err(|_| ())?),
                _ => return Err(()),
            });
        }
    }
    Ok(result)
}

fn float_seconds(value: f64) -> Option<u64> {
    let nanos = (value * 1_000_000_000.0).round();
    // u64::MAX as f64 rounds up to 2^64. Reject overflow before casting.
    (nanos.is_finite() && value >= 0.0 && nanos < u64::MAX as f64).then(|| nanos as u64)
}

fn scalar_time(value: WireScalar, encoding: ScalarEncoding) -> Option<u64> {
    match (value, encoding) {
        (WireScalar::Varint(value), ScalarEncoding::Varint(unit))
        | (WireScalar::Fixed64(value), ScalarEncoding::Fixed64(unit)) => {
            value.checked_mul(unit.multiplier())
        }
        (WireScalar::Fixed32(value), ScalarEncoding::Fixed32(unit)) => {
            u64::from(value).checked_mul(unit.multiplier())
        }
        (WireScalar::Fixed32(value), ScalarEncoding::Float32Seconds) => {
            float_seconds(f64::from(f32::from_bits(value)))
        }
        (WireScalar::Fixed64(value), ScalarEncoding::Float64Seconds) => {
            float_seconds(f64::from_bits(value))
        }
        _ => None,
    }
}

impl TimestampRule {
    pub fn extract(&self, payload: &[u8]) -> ExtractedTime {
        let valid = match self {
            Self::Scalar { path, .. } => valid_path(path),
            Self::SecondsNanos { seconds, nanos } => {
                valid_path(seconds) && valid_path(nanos) && seconds != nanos
            }
        };
        if !valid {
            return ExtractedTime::Invalid;
        }
        let result = match self {
            Self::Scalar { path, encoding } => match field_value(payload, path) {
                Ok(Some(value)) => scalar_time(value, *encoding).map(ExtractedTime::Value),
                Ok(None) => return ExtractedTime::Missing,
                Err(()) => None,
            },
            Self::SecondsNanos { seconds, nanos } => {
                match (field_value(payload, seconds), field_value(payload, nanos)) {
                    (Ok(None), Ok(None)) => return ExtractedTime::Missing,
                    (Ok(sec), Ok(ns)) => {
                        let varint_or_zero = |value| match value {
                            None => Some(0),
                            Some(WireScalar::Varint(value)) => Some(value),
                            _ => None,
                        };
                        varint_or_zero(sec)
                            .zip(varint_or_zero(ns))
                            .and_then(|(sec, ns)| {
                                if ns >= 1_000_000_000 {
                                    return None;
                                }
                                sec.checked_mul(1_000_000_000)?.checked_add(ns)
                            })
                            .map(ExtractedTime::Value)
                    }
                    _ => None,
                }
            }
        };
        result.unwrap_or(ExtractedTime::Invalid)
    }
}

/// Counts shown to callers before choosing a timeline. A missing timestamp
/// cannot be mistaken for a successful extraction or a zero-valued timestamp.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtractionStats {
    pub valid: u64,
    pub missing: u64,
    pub invalid: u64,
    pub unconfigured: u64,
}
impl ExtractionStats {
    fn observe(&mut self, result: ExtractedTime) {
        match result {
            ExtractedTime::Value(_) => self.valid += 1,
            ExtractedTime::Missing => self.missing += 1,
            ExtractedTime::Invalid => self.invalid += 1,
            ExtractedTime::Unconfigured => self.unconfigured += 1,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopicStats {
    pub measured: ExtractionStats,
    pub published: ExtractionStats,
}

pub type TopicId = usize;

/// A locator into the original, unchanged input files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedMessage {
    pub topic_id: TopicId,
    pub file_index: usize,
    pub payload_offset: u64,
    pub payload_len: usize,
    pub recorded: u64,
    pub measured: Option<u64>,
    pub published: Option<u64>,
}

impl IndexedMessage {
    pub fn time(&self, axis: TimeAxis, missing: MissingTime) -> Option<u64> {
        let selected = match axis {
            TimeAxis::Recorded => Some(self.recorded),
            TimeAxis::Measured => self.measured,
            TimeAxis::Published => self.published,
        };
        selected.or_else(|| (missing == MissingTime::UseRecorded).then_some(self.recorded))
    }

    /// Read only this payload, reusing caller-owned storage. Readers must be
    /// the same files in the same order used to build the index.
    pub fn read_payload<R: Read + Seek>(
        &self,
        readers: &mut [R],
        out: &mut Vec<u8>,
    ) -> Result<(), RecordError> {
        let reader = readers
            .get_mut(self.file_index)
            .ok_or_else(|| RecordError::Format("timeline file index out of bounds".into()))?;
        let end = self
            .payload_offset
            .checked_add(self.payload_len as u64)
            .ok_or_else(|| RecordError::Format("timeline payload offset overflow".into()))?;
        if end > reader.seek(SeekFrom::End(0))? {
            return Err(RecordError::Format(
                "timeline payload outside source file".into(),
            ));
        }
        out.try_reserve_exact(self.payload_len.saturating_sub(out.len()))
            .map_err(|_| RecordError::Format("cannot allocate message payload".into()))?;
        out.resize(self.payload_len, 0);
        reader.seek(SeekFrom::Start(self.payload_offset))?;
        reader.read_exact(out)?;
        Ok(())
    }
}

/// Scan progress for a background job. Counts are monotonic within a build.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanProgress {
    pub chunks_done: usize,
    pub total_chunks: usize,
    pub messages_indexed: usize,
}

/// Owns a single set of message locators for any number of Record segments.
#[derive(Debug, Default)]
pub struct TimelineIndex {
    entries: Vec<IndexedMessage>,
    topics: Vec<String>,
    topic_ids: HashMap<String, TopicId>,
    stats: Vec<TopicStats>,
}

impl TimelineIndex {
    /// Explicit second-stage scan, suitable for a background task. This never
    /// changes default startup. No message bodies are kept after each chunk.
    /// Cancellation is checked between messages/chunks; a cancelled build
    /// returns no partial index.
    pub fn build<R: Read + Seek>(
        readers: &mut [R],
        records: &[RecordInfo],
        extractor: &mut impl TimestampExtractor,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<Self, RecordError> {
        Self::build_with_progress(readers, records, extractor, |_| cancelled())
    }

    /// Calls the observer at each chunk boundary and between messages. Return
    /// true to cancel. A UI should throttle progress updates in its observer.
    pub fn build_with_progress<R: Read + Seek>(
        readers: &mut [R],
        records: &[RecordInfo],
        extractor: &mut impl TimestampExtractor,
        mut observer: impl FnMut(ScanProgress) -> bool,
    ) -> Result<Self, RecordError> {
        if readers.len() != records.len() {
            return Err(RecordError::Format(
                "timeline requires one metadata entry per file".into(),
            ));
        }
        let mut index = Self::default();
        let mut cursor = ChunkMessages::default();
        let mut progress = ScanProgress {
            total_chunks: records.iter().map(|record| record.chunks.len()).sum(),
            ..Default::default()
        };
        if observer(progress) {
            return Err(RecordError::Io(std::io::ErrorKind::Interrupted.into()));
        }
        for (file_index, (reader, info)) in readers.iter_mut().zip(records).enumerate() {
            if info.header.compress != 0 {
                return Err(RecordError::Format(
                    "compressed timeline chunks are unsupported".into(),
                ));
            }
            let types: HashMap<_, _> = info
                .channels
                .iter()
                .map(|channel| (channel.name.as_str(), channel.message_type.as_str()))
                .collect();
            for chunk in &info.chunks {
                if observer(progress) {
                    return Err(RecordError::Io(std::io::ErrorKind::Interrupted.into()));
                }
                cursor.load(reader, chunk)?;
                while let Some(message) = cursor.next_message()? {
                    if observer(progress) {
                        return Err(RecordError::Io(std::io::ErrorKind::Interrupted.into()));
                    }
                    let name = message.channel_name.as_ref();
                    let topic_id = if let Some(id) = index.topic_ids.get(name) {
                        *id
                    } else {
                        let id = index.topics.len();
                        index.topics.push(name.to_owned());
                        index.topic_ids.insert(name.to_owned(), id);
                        index.stats.push(TopicStats::default());
                        id
                    };
                    let (measured, published) =
                        extractor.extract(name, types.get(name).copied(), message.data);
                    index.stats[topic_id].measured.observe(measured);
                    index.stats[topic_id].published.observe(published);
                    index.entries.push(IndexedMessage {
                        topic_id,
                        file_index,
                        payload_offset: message.payload_offset,
                        payload_len: message.data.len(),
                        recorded: message.time,
                        measured: measured.value(),
                        published: published.value(),
                    });
                    progress.messages_indexed = index.entries.len();
                }
                progress.chunks_done += 1;
            }
        }
        if observer(progress) {
            return Err(RecordError::Io(std::io::ErrorKind::Interrupted.into()));
        }
        Ok(index)
    }

    pub fn entries(&self) -> &[IndexedMessage] {
        &self.entries
    }
    pub fn topics(&self) -> &[String] {
        &self.topics
    }
    pub fn topic_id(&self, topic: &str) -> Option<TopicId> {
        self.topic_ids.get(topic).copied()
    }
    pub fn stats(&self, topic_id: TopicId) -> Option<&TopicStats> {
        self.stats.get(topic_id)
    }

    /// Globally sort across topics, chunks and files; ties are deterministic
    /// in file/physical offset order. Switching axes reuses all locators.
    pub fn view(&self, axis: TimeAxis, missing: MissingTime) -> TimelineView<'_> {
        let mut order: Vec<_> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(id, entry)| entry.time(axis, missing).map(|time| (time, id)))
            .collect();
        order.sort_unstable_by_key(|&(time, id)| {
            let entry = &self.entries[id];
            (time, entry.file_index, entry.payload_offset, id)
        });
        let mut by_topic = vec![Vec::new(); self.topics.len()];
        for (position, &(_, id)) in order.iter().enumerate() {
            by_topic[self.entries[id].topic_id].push(position);
        }
        TimelineView {
            index: self,
            order,
            by_topic,
            axis,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TimedMessage<'a> {
    pub playback_time: u64,
    pub message: &'a IndexedMessage,
}

pub struct TimelineView<'a> {
    index: &'a TimelineIndex,
    order: Vec<(u64, usize)>,
    // Positions into order, sorted by the same axis; seek never scans other topics.
    by_topic: Vec<Vec<usize>>,
    pub axis: TimeAxis,
}

impl<'a> TimelineView<'a> {
    pub fn bounds(&self) -> Option<(u64, u64)> {
        Some((self.order.first()?.0, self.order.last()?.0))
    }

    fn item(&self, (time, id): (u64, usize)) -> TimedMessage<'a> {
        TimedMessage {
            playback_time: time,
            message: &self.index.entries[id],
        }
    }

    /// Inclusive range on the selected time axis; None selects all topics.
    pub fn range<'b>(
        &'b self,
        start: u64,
        end: u64,
        topics: Option<&'b HashSet<TopicId>>,
    ) -> impl Iterator<Item = TimedMessage<'a>> + 'b {
        let first = self.order.partition_point(|entry| entry.0 < start);
        let last = self
            .order
            .partition_point(|entry| entry.0 <= end)
            .max(first);
        self.order[first..last]
            .iter()
            .copied()
            .map(|entry| self.item(entry))
            .filter(move |entry| {
                topics.is_none_or(|topics| topics.contains(&entry.message.topic_id))
            })
    }

    /// Fast range for one subscribed topic without scanning the global order.
    pub fn topic_range(
        &self,
        topic: TopicId,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = TimedMessage<'a>> + '_ {
        let ordered = self
            .by_topic
            .get(topic)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let first = ordered.partition_point(|&position| self.order[position].0 < start);
        let last = ordered
            .partition_point(|&position| self.order[position].0 <= end)
            .max(first);
        ordered[first..last]
            .iter()
            .map(|&position| self.item(self.order[position]))
    }

    /// Closest message timestamp strictly before current_time on this view's
    /// axis, for the specified topic only. Equal timestamps are skipped so a
    /// host seeking by time always moves backwards. None means no previous
    /// eligible message (including an unknown/empty topic). O(log n) with no I/O.
    pub fn previous_message_time(&self, topic: TopicId, current_time: u64) -> Option<u64> {
        let ordered = self.by_topic.get(topic)?;
        let before = ordered.partition_point(|&position| self.order[position].0 < current_time);
        let position = *ordered.get(before.checked_sub(1)?)?;
        Some(self.order[position].0)
    }

    /// Closest message timestamp strictly after current_time on this view's
    /// axis, for the specified topic only. Duplicate timestamps are stepped
    /// over together. None means no next eligible message. O(log n), no I/O.
    pub fn next_message_time(&self, topic: TopicId, current_time: u64) -> Option<u64> {
        let ordered = self.by_topic.get(topic)?;
        let after = ordered.partition_point(|&position| self.order[position].0 <= current_time);
        let position = *ordered.get(after)?;
        Some(self.order[position].0)
    }

    /// Latest message at/before target for each requested topic on this same
    /// axis. Equal timestamps choose the last physical record consistently.
    /// Binary search each topic's position list instead of scanning messages.
    pub fn backfill(&self, target: u64, topics: &HashSet<TopicId>) -> Vec<TimedMessage<'a>> {
        let mut positions = Vec::with_capacity(topics.len());
        for topic in topics {
            if let Some(ordered) = self.by_topic.get(*topic) {
                let last = ordered.partition_point(|&position| self.order[position].0 <= target);
                if last > 0 {
                    positions.push(ordered[last - 1]);
                }
            }
        }
        positions.sort_unstable();
        positions
            .into_iter()
            .map(|position| self.item(self.order[position]))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 128 {
            out.push(v as u8 | 128);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn bytes_field(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
        varint(u64::from(field) << 3 | 2, out);
        varint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }

    #[test]
    fn header_after_large_payload_and_two_independent_timestamps() {
        let mut payload = Vec::new();
        bytes_field(9, &vec![0xff; 1_048_576], &mut payload);
        let mut header = vec![8]; // uint64, field 1
        varint(1_700_000_000_123_456_789, &mut header);
        header.push(17); // double, field 2
        header.extend(1.25f64.to_le_bytes());
        bytes_field(3, &header, &mut payload);
        let measured = TimestampRule::Scalar {
            path: vec![3, 1],
            encoding: ScalarEncoding::Varint(TimeUnit::Nanoseconds),
        };
        let published = TimestampRule::Scalar {
            path: vec![3, 2],
            encoding: ScalarEncoding::Float64Seconds,
        };
        assert_eq!(
            measured.extract(&payload),
            ExtractedTime::Value(1_700_000_000_123_456_789)
        );
        assert_eq!(
            published.extract(&payload),
            ExtractedTime::Value(1_250_000_000)
        );
        // No arbitrary byte cutoff and no attempt to decode opaque image bytes.
        assert_eq!(measured.extract(&payload[..1000]), ExtractedTime::Invalid);
    }

    #[test]
    fn split_seconds_and_nanos_validate_range_and_default_components() {
        let rule = TimestampRule::SecondsNanos {
            seconds: vec![1, 1],
            nanos: vec![1, 2],
        };
        let mut payload = Vec::new();
        bytes_field(1, &[8, 2, 16, 3], &mut payload);
        assert_eq!(rule.extract(&payload), ExtractedTime::Value(2_000_000_003));
        let mut payload = Vec::new();
        bytes_field(1, &[16, 3], &mut payload);
        assert_eq!(rule.extract(&payload), ExtractedTime::Value(3));
        assert_eq!(rule.extract(&[]), ExtractedTime::Missing);
        let mut header = vec![8, 1, 16];
        varint(1_000_000_000, &mut header);
        let mut payload = Vec::new();
        bytes_field(1, &header, &mut payload);
        assert_eq!(rule.extract(&payload), ExtractedTime::Invalid);
    }

    #[test]
    fn invalid_wire_overflow_and_missing_do_not_become_valid_times() {
        let rule = TimestampRule::Scalar {
            path: vec![1],
            encoding: ScalarEncoding::Varint(TimeUnit::Seconds),
        };
        let mut too_big = vec![8];
        varint(u64::MAX, &mut too_big);
        assert_eq!(rule.extract(&too_big), ExtractedTime::Invalid);
        assert_eq!(rule.extract(&[8, 0x80]), ExtractedTime::Invalid);
        assert_eq!(rule.extract(&[10, 0]), ExtractedTime::Invalid);
        assert_eq!(rule.extract(&[16, 4]), ExtractedTime::Missing);
        assert_eq!(rule.extract(&[8, 0]), ExtractedTime::Value(0));
        // Scalar duplicates follow Protobuf's last-one-wins rule.
        assert_eq!(
            rule.extract(&[8, 1, 8, 2]),
            ExtractedTime::Value(2_000_000_000)
        );
        let float = TimestampRule::Scalar {
            path: vec![1],
            encoding: ScalarEncoding::Float64Seconds,
        };
        for number in [-1.0, f64::NAN, f64::INFINITY, 1.0e20] {
            let mut bytes = vec![9];
            bytes.extend(number.to_le_bytes());
            assert_eq!(float.extract(&bytes), ExtractedTime::Invalid);
        }
    }

    #[test]
    fn topic_step_strict_distinct_timestamps_and_boundaries() {
        let entry =
            |topic_id, file_index, payload_offset, recorded, measured, published| IndexedMessage {
                topic_id,
                file_index,
                payload_offset,
                payload_len: 1,
                recorded,
                measured,
                published,
            };
        // Physically unordered, multiple files, duplicate times, another topic,
        // zero and u64::MAX, plus a declared topic with no messages.
        let index = TimelineIndex {
            topics: vec!["/target".into(), "/other".into(), "/empty".into()],
            entries: vec![
                entry(0, 0, 100, 30, Some(40), Some(20)),
                entry(0, 1, 200, 10, Some(20), Some(40)),
                entry(1, 0, 300, 20, Some(25), Some(25)),
                entry(0, 1, 400, 10, Some(20), Some(40)),
                entry(0, 0, 500, 0, None, None),
                entry(0, 1, 600, u64::MAX, None, None),
            ],
            ..TimelineIndex::default()
        };
        let recorded = index.view(TimeAxis::Recorded, MissingTime::UseRecorded);
        // No overflow/underflow; skip all duplicate timestamps at current time.
        assert_eq!(recorded.previous_message_time(0, 0), None);
        assert_eq!(recorded.next_message_time(0, u64::MAX), None);
        assert_eq!(recorded.previous_message_time(0, 10), Some(0));
        assert_eq!(recorded.next_message_time(0, 10), Some(30));
        assert_eq!(recorded.previous_message_time(0, 20), Some(10));
        assert_eq!(recorded.next_message_time(0, 20), Some(30));
        assert_eq!(recorded.next_message_time(0, 30), Some(u64::MAX));
        assert_eq!(recorded.previous_message_time(0, u64::MAX), Some(30));
        assert_eq!(recorded.previous_message_time(1, 21), Some(20));
        assert_eq!(recorded.next_message_time(1, 20), None);
        for topic in [2, usize::MAX] {
            assert_eq!(recorded.previous_message_time(topic, u64::MAX), None);
            assert_eq!(recorded.next_message_time(topic, 0), None);
        }
        let measured = index.view(TimeAxis::Measured, MissingTime::Exclude);
        assert_eq!(measured.next_message_time(0, 0), Some(20));
        assert_eq!(measured.next_message_time(0, 20), Some(40));
        assert_eq!(measured.previous_message_time(0, 40), Some(20));
        assert_eq!(measured.next_message_time(0, 40), None);
        assert_eq!(measured.previous_message_time(0, 20), None);
        let fallback = index.view(TimeAxis::Measured, MissingTime::UseRecorded);
        assert_eq!(fallback.previous_message_time(0, 20), Some(0));
        assert_eq!(fallback.next_message_time(0, 40), Some(u64::MAX));
        let published = index.view(TimeAxis::Published, MissingTime::Exclude);
        assert_eq!(published.next_message_time(0, 20), Some(40));
        assert_eq!(published.previous_message_time(0, 40), Some(20));
    }

    #[test]
    fn topic_rule_overrides_type_default() {
        let mut rules = TimestampRules::default();
        let rule = |path| TimestampRule::Scalar {
            path: vec![path],
            encoding: ScalarEncoding::Varint(TimeUnit::Milliseconds),
        };
        rules.by_message_type.insert(
            "example.Type".into(),
            TopicTimeRules {
                measured: Some(rule(1)),
                published: None,
            },
        );
        rules.by_topic.insert(
            "/special".into(),
            TopicTimeRules {
                measured: Some(rule(2)),
                published: None,
            },
        );
        assert_eq!(
            rules.extract("/default", Some("example.Type"), &[8, 7, 16, 8]),
            (ExtractedTime::Value(7_000_000), ExtractedTime::Unconfigured)
        );
        assert_eq!(
            rules.extract("/special", Some("example.Type"), &[8, 7, 16, 8]),
            (ExtractedTime::Value(8_000_000), ExtractedTime::Unconfigured)
        );
        assert_eq!(
            rules.extract("/unknown", None, &[]),
            (ExtractedTime::Unconfigured, ExtractedTime::Unconfigured)
        );
    }
}
