//! Fills device profiles from proxy recordings.
//!
//! `traffic.json` provides the user agent, client hints, and header order for each request type.
//! Session payloads provide probe durations, startup and pending times, benchmark speeds, media
//! observations, first-payload intervals, and loader timestamps, kept apart for sites and
//! challenge pages. Most values use the median across sessions. Loader timestamps come from a
//! single session chosen by median send time, so they remain consistent.
//!
//! Explicitly supported browser captures also derive TLS, HTTP/2 settings and stream weights.
//! Values that captures cannot provide stay unchanged: engine, page layout, interaction,
//! resource timing phases, orchestrator pacing, and navigator properties. `build_profile` writes
//! the stored answers.

mod headers;
mod transport;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use url::Url;

use self::headers::Headers;
use super::CHALLENGE_HOST;
use super::recorded::{CapturedSession, Recording};
use crate::Browser;
use crate::challenge::merge::OptionSource;
use crate::challenge::payload::Field;
use crate::challenge::program::PreparedSession;
use crate::challenge::state::{Intervals, ScriptState};
use crate::embedding_page::extra_params::{ElapsedTimes, Timeline};
use crate::http::{HeaderOrder, RequestKind};
use crate::js::{self, JsObject, JsValue, Payload};
use crate::script::Source;
use crate::stage2::analysis;
use crate::stage2::benchmark::WorkerCosts;
use crate::stage2::interaction::{self, click};
use crate::stage2::probes::ice;
use crate::stage2::probes::media::Measurement;
use crate::stage2::reference;
use crate::stage2::registry::{AUDIT_PROBE, Kind, Operation};
use crate::stage2::replay::Answers;

/// Updates measured profile values from `recordings`. Returns notes about the sources used and data
/// skipped. Other profile values stay unchanged.
pub fn fill(profile: &mut Value, recordings: &[Recording]) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    for recording in recordings {
        let dir = recording.dir.display();
        for skipped in &recording.skipped {
            notes.push(format!("{dir}: left out {skipped}"));
        }
    }
    let requests = recordings
        .iter()
        .flat_map(|recording| &recording.traffic.requests);
    fill_headers(profile, Headers::observe(requests), &mut notes)?;
    let script_fetch = recordings
        .iter()
        .find_map(loader_fetch_ms)
        .or_else(|| section(profile, "/timeline/script_fetch").ok()?.as_f64())
        .context("the profile's timeline has no script_fetch")?;
    if let Some(script_fetch) = recordings.iter().find_map(loader_fetch_ms) {
        *section(profile, "/timeline/script_fetch")? = Value::from(script_fetch);
        notes.push(format!(
            "timeline.script_fetch: measured loader redirect chain {script_fetch} ms"
        ));
    }
    let mut reported = Reported {
        script_fetch,
        ..Reported::default()
    };
    for recording in recordings {
        for (name, session) in &recording.sessions {
            let path = recording.dir.join(name);
            for problem in reported.read(recording, session) {
                notes.push(format!("{}: {problem:#}", path.display()));
            }
        }
    }
    reported.fill(profile, &mut notes)?;
    Ok(notes)
}

fn loader_fetch_ms(recording: &Recording) -> Option<f64> {
    let mut chain = recording
        .traffic
        .requests
        .iter()
        .filter(|request| request.url.contains("/turnstile/v0/api.js"))
        .collect::<Vec<_>>();
    chain.sort_by_key(|request| request.received_ms);
    let first = chain.first()?;
    let last = chain.last()?;
    let elapsed = last.answered_ms? - first.received_ms;
    (elapsed >= 0).then_some(elapsed as f64)
}

/// Updates header orders and browser identity headers for the request types found in the traffic.
fn fill_headers(profile: &mut Value, headers: Headers, notes: &mut Vec<String>) -> Result<()> {
    let own = section(profile, "/transport/headers")?
        .as_object_mut()
        .context("the profile's transport headers are not an object")?;
    let sent = headers.identity.len();
    for (name, value) in headers.identity {
        // Preserve the spelling of headers already in the profile.
        let existing = own
            .keys()
            .find(|key| key.eq_ignore_ascii_case(&name))
            .cloned();
        own.insert(existing.unwrap_or(name), Value::String(value));
    }
    notes.push(format!(
        "transport.headers: the user agent and client hints, {sent} headers from traffic.json"
    ));
    let orders = section(profile, "/transport/requests/headers")?
        .as_object_mut()
        .context("the profile's header orders are not an object")?;
    let observed = &headers.orders;
    for (kind, order) in observed {
        orders.insert(kind.to_string(), serde_json::to_value(order)?);
    }
    // Use one header order if the browser sends the same order before and after a script redirect.
    if let Some(redirect) = observed.get(&RequestKind::ScriptRedirect)
        && observed.get(&RequestKind::Script) == Some(redirect)
    {
        orders.remove(&RequestKind::ScriptRedirect.to_string());
    }
    serde_json::from_value::<HeaderOrder>(Value::Object(orders.clone()))
        .context("the derived header orders are not valid")?;
    let kept: Vec<&str> = orders
        .keys()
        .filter(|kind| !observed.keys().any(|seen| seen.to_string() == **kind))
        .map(String::as_str)
        .collect();
    let kept = if kept.is_empty() {
        "none".to_owned()
    } else {
        kept.join(", ")
    };
    notes.push(format!(
        "transport.requests.headers: {} kinds from traffic.json; kept the profile's {kept}",
        observed.len(),
    ));
    Ok(())
}

/// Measurements collected from session payloads for use in a profile.
#[derive(Default)]
struct Reported {
    /// Loader fetch time from the profile; payloads do not report it.
    script_fetch: f64,
    /// Probe durations by family.
    durations: BTreeMap<&'static str, Vec<i64>>,
    startup_ms: Vec<i64>,
    pending_ms: Vec<i64>,
    benchmark: Vec<WorkerCosts>,
    /// The first session's media observations.
    media: Option<Measurement>,
    intervals: Vec<Intervals>,
    /// Loader timestamps from ordinary sites.
    timelines: Vec<Timeline>,
    /// Loader timestamps from challenge pages, whose orchestrator renders once its first
    /// response arrives.
    challenge_page_timelines: Vec<Timeline>,
    worker_fetch_rejected: Option<bool>,
    saw_network_info: bool,
    connection: Option<JsObject>,
    navigator: Option<JsObject>,
    interaction: Option<InteractionObservation>,
}

struct InteractionObservation {
    checkbox: Value,
    width: Option<u32>,
    height: Option<u32>,
    device_pixel_ratio: Option<f64>,
    touch: Option<bool>,
}

impl Reported {
    /// Collects measurements from `session` and returns notes about data it could not read.
    fn read(&mut self, recording: &Recording, session: &CapturedSession) -> Vec<anyhow::Error> {
        let source = match session.source() {
            Ok(source) => source,
            Err(error) => return vec![error.context("deobfuscating the iframe script")],
        };
        let mut problems = Vec::new();
        let first = session.first_payload();
        if let Err(error) = first.and_then(|first| self.read_first(&source, first, &mut problems)) {
            problems.push(error.context("reading the first payload"));
        }
        if let Err(error) = self.read_records(recording, session, &source, &mut problems) {
            problems.push(error.context("reading the probe records"));
        }
        if self.interaction.is_none()
            && let Err(error) = self.read_interaction(session, &source)
        {
            problems.push(error.context("reading the interaction record"));
        }
        problems
    }

    /// Extracts checkbox bounds and viewport flags when a session includes an interaction POST.
    fn read_interaction(&mut self, session: &CapturedSession, source: &Source) -> Result<()> {
        let programs = session.programs()?;
        let Some(checkbox_program) = programs.get(1) else {
            return Ok(());
        };
        let Some(payload) = session.last_payload() else {
            return Ok(());
        };
        let listing = source.disassemble(checkbox_program)?;
        let plan = interaction::recover(&listing)?;
        let Some(counter) = payload.get(&plan.counter).and_then(JsValue::as_u64) else {
            return Ok(());
        };
        let Some(record) = payload
            .get(&counter.to_string())
            .and_then(JsValue::as_object)
        else {
            return Ok(());
        };
        let Some(click_obj) = record.get(&plan.click.output).and_then(JsValue::as_object) else {
            return Ok(());
        };
        let num = |src: click::Source, prop: &str| -> Option<f64> {
            let (key, _) = plan
                .click
                .fields
                .iter()
                .find(|(_, read)| read.source == src && read.property == prop)?;
            let val = click_obj.get(key)?;
            val.as_f64().or_else(|| val.as_str()?.parse::<f64>().ok())
        };
        let (Some(x), Some(y), Some(width), Some(height)) = (
            num(click::Source::Rect, "x"),
            num(click::Source::Rect, "y"),
            num(click::Source::Rect, "width"),
            num(click::Source::Rect, "height"),
        ) else {
            return Ok(());
        };
        let touch = plan
            .click
            .fields
            .iter()
            .find(|(_, read)| read.source == click::Source::Derived && read.property == "is_touch")
            .and_then(|(key, _)| click_obj.get(key))
            .and_then(|val| match val {
                JsValue::Bool(b) => Some(*b),
                JsValue::String(s) => s.parse::<bool>().ok(),
                _ => None,
            });
        self.interaction = Some(InteractionObservation {
            checkbox: serde_json::json!({
                "x": x,
                "y": y,
                "width": width,
                "height": height,
            }),
            width: num(click::Source::Window, "innerWidth").map(|v| v.round() as u32),
            height: num(click::Source::Window, "innerHeight").map(|v| v.round() as u32),
            device_pixel_ratio: num(click::Source::Window, "devicePixelRatio"),
            touch,
        });
        Ok(())
    }

    /// Collects first-payload intervals and the loader timestamps passed from the site to the
    /// iframe.
    fn read_first(
        &mut self,
        source: &Source,
        payload: &Payload,
        problems: &mut Vec<anyhow::Error>,
    ) -> Result<()> {
        // Extraction only needs an iframe URL with the same origin as the POSTs.
        let iframe = Url::parse(&format!("https://{CHALLENGE_HOST}/"))?;
        let prepared = PreparedSession::try_new(source, &iframe)?;
        let mapping = prepared.mapping()?;
        let state = prepared.state()?;
        let fields = &prepared.program().payload_fields;
        match state.intervals(fields, mapping.merged(), payload) {
            Ok(intervals) => self.intervals.push(intervals),
            Err(error) => problems.push(error.context("reading the first payload")),
        }
        let mut message = JsObject::new();
        let mut implicit_render = None;
        for entry in &mapping.0 {
            let Some(value) = reported(payload, fields, &state, &entry.option) else {
                continue;
            };
            match &entry.source {
                OptionSource::Message(key) => {
                    message.insert(key.clone(), value.clone());
                }
                // The loader samples its own stack as it renders the page's widgets.
                OptionSource::Samples(_) => {
                    let sample = value.as_array().and_then(|samples| samples.first());
                    implicit_render = sample.and_then(|sample| sample.get("t")?.as_i64());
                }
                _ => {}
            }
        }
        // The orchestrator passes its page data only to widgets on challenge pages.
        let challenge_page = message.get("chlPageData").is_some_and(js::truthy);
        let times: ElapsedTimes = js::from_value(JsValue::Object(message))
            .context("the first payload lacks the loader's elapsed times")?;
        let implicit_render =
            implicit_render.context("the first payload lacks the loader's stack sample")?;
        let timeline = Timeline::from_times(&times, implicit_render, self.script_fetch);
        if challenge_page {
            self.challenge_page_timelines.push(timeline);
        } else {
            self.timelines.push(timeline);
        }
        Ok(())
    }

    /// Collects probe durations, benchmark speeds, the first media connection, and probe times
    /// relative to the POSTs.
    fn read_records(
        &mut self,
        recording: &Recording,
        session: &CapturedSession,
        source: &Source,
        problems: &mut Vec<anyhow::Error>,
    ) -> Result<()> {
        let program = session.program()?;
        let payload = session.probe_payload()?;
        let analysis = analysis::analyze(source, &program)?;
        let plan = analysis.plan();
        let envelope = &plan.record_fields;
        let completion = &envelope.completion;
        let (mut first_started, mut last_finished) = (i64::MAX, i64::MIN);
        for probe in plan.probes() {
            let record = payload
                .get(&probe.index.to_string())
                .and_then(JsValue::as_object)
                .with_context(|| format!("the payload has no record for probe {}", probe.index))?;
            let mark = |name: &str| record.get(name).and_then(JsValue::as_i64);
            let (Some(started), Some(finished)) =
                (mark(&completion.started), mark(&completion.finished))
            else {
                bail!("probe {}'s record has no clock marks", probe.index);
            };
            first_started = first_started.min(started);
            last_finished = last_finished.max(finished);
            let Some(operation) = &probe.operation else {
                continue;
            };
            match operation {
                Operation::Benchmark { fields } => match fields.costs(record) {
                    Ok(costs) => self.benchmark.push(costs),
                    Err(error) => problems.push(error.context("reading the benchmark")),
                },
                Operation::Media { fields } if self.media.is_none() => {
                    let names = envelope.names();
                    let mut observed = record.clone();
                    observed.retain(|name, _| !names.contains(&name.as_str()));
                    plan.vocabulary()
                        .rewrite_to_reference(probe.position(), &mut observed);
                    match fields.observed(&observed, started) {
                        Ok(media) => self.media = Some(host_candidates_only(media)),
                        Err(error) => problems.push(error.context("reading the media probe")),
                    }
                }
                Operation::WorkerFetch { .. } if self.worker_fetch_rejected.is_none() => {
                    let mut observed = record.clone();
                    plan.vocabulary()
                        .rewrite_to_reference(probe.position(), &mut observed);
                    if let Some(status) = observed
                        .get(reference::WORKER_FETCH_STATUS)
                        .and_then(JsValue::as_str)
                    {
                        self.worker_fetch_rejected = Some(status == "fetch_error");
                    }
                }
                Operation::NetworkInformation(fields) if !self.saw_network_info => {
                    self.saw_network_info = true;
                    let mut observed = record.clone();
                    plan.vocabulary()
                        .rewrite_to_reference(probe.position(), &mut observed);
                    let mut conn = JsObject::new();
                    for (output_name, prop_name) in &fields.properties {
                        if let Some(value) = observed
                            .get(output_name)
                            .or_else(|| record.get(output_name))
                            && !value.is_null()
                        {
                            conn.insert(prop_name.clone(), value.clone());
                        }
                    }
                    if !conn.is_empty() {
                        self.connection = Some(conn);
                    }
                }
                Operation::WorkerNavigator(fields) if self.navigator.is_none() => {
                    let mut observed = record.clone();
                    plan.vocabulary()
                        .rewrite_to_reference(probe.position(), &mut observed);
                    if let Some(nav_obj) = observed
                        .get(reference::WORKER_NAVIGATOR_RESULT)
                        .and_then(JsValue::as_object)
                    {
                        let mut nav = JsObject::new();
                        for (output_name, prop_name) in &fields.properties {
                            if let Some(value) = nav_obj.get(output_name) {
                                nav.insert(prop_name.clone(), value.clone());
                            }
                        }
                        if !nav.is_empty() {
                            self.navigator = Some(nav);
                        }
                    }
                }
                _ => {}
            }
            // The solver measures its own benchmark's duration.
            let family = operation.family();
            if family != Kind::Benchmark
                && let Some(duration) = mark(&completion.duration)
            {
                self.durations
                    .entry(family.as_str())
                    .or_default()
                    .push(duration);
            }
        }
        let posts = recording.post_times(session)?;
        self.startup_ms
            .push(first_started - posts.first_answered_ms);
        // The schedule reserves a millisecond after each probe.
        self.pending_ms
            .push(posts.second_sent_ms - last_finished - 1);
        Ok(())
    }

    fn fill(self, profile: &mut Value, notes: &mut Vec<String>) -> Result<()> {
        // The challenge-page timeline is optional, so a profile may not have one to replace.
        if !self.challenge_page_timelines.is_empty() {
            let profile = profile
                .as_object_mut()
                .context("the profile is not an object")?;
            profile
                .entry("challenge_page_timeline")
                .or_insert(Value::Null);
        }
        let mut filled = |pointer: &str, value: Option<Value>, source: &str| -> Result<()> {
            let name = pointer.trim_start_matches('/').replace('/', ".");
            match value {
                Some(value) => {
                    *section(profile, pointer)? = value;
                    notes.push(format!("{name}: {source}"));
                }
                None => notes.push(format!(
                    "{name}: kept the profile's; no session reported it"
                )),
            }
            Ok(())
        };
        let sessions = |count: usize| format!("medians of {count} sessions");

        let durations: BTreeMap<&str, u32> = self
            .durations
            .into_iter()
            .filter_map(|(family, durations)| Some((family, unsigned(median(durations)?))))
            .collect();
        let count = self.startup_ms.len();
        let durations = (!durations.is_empty()).then_some(durations);
        filled("/second/durations", json(durations)?, &sessions(count))?;
        for (pointer, values) in [
            ("/second/startup_ms", self.startup_ms),
            ("/second/pending_ms", self.pending_ms),
        ] {
            filled(
                pointer,
                json(median(values).map(unsigned))?,
                &sessions(count),
            )?;
        }

        let benchmarks = self.benchmark.len();
        let benchmark = self.benchmark.into_iter().reduce(|mut all, costs| {
            all.compile_ms.extend(costs.compile_ms);
            for (speeds, more) in all
                .kernel_ms_per_million
                .iter_mut()
                .zip(costs.kernel_ms_per_million)
            {
                speeds.extend(more);
            }
            all
        });
        let source = format!("every round of {benchmarks} sessions");
        filled("/second/facts/benchmark_worker", json(benchmark)?, &source)?;
        let source = "the first session's, its addresses replaced";
        filled("/second/facts/media", json(self.media)?, source)?;

        let intervals = median_intervals(&self.intervals);
        filled(
            "/intervals",
            json(intervals)?,
            &sessions(self.intervals.len()),
        )?;

        // Use one session to keep timestamps consistent. Choose the session with the median loader
        // send time.
        for (pointer, mut timelines, kind) in [
            ("/timeline", self.timelines, "site"),
            (
                "/challenge_page_timeline",
                self.challenge_page_timelines,
                "challenge-page",
            ),
        ] {
            let count = timelines.len();
            timelines.sort_by_key(|timeline| timeline.sent);
            let source = format!(
                "the median of {count} {kind} widget sessions by send time; script_fetch kept, as \
                 no payload reports it"
            );
            filled(pointer, json(timelines.get(count / 2))?, &source)?;
        }

        let facts = section(profile, "/second/facts")?
            .as_object_mut()
            .context("the profile's second.facts is not an object")?;
        if let Some(rejected) = self.worker_fetch_rejected {
            facts.insert("worker_fetch_rejected".into(), Value::Bool(rejected));
            if rejected {
                notes.push(
                    "second.facts.worker_fetch_rejected: true (WorkerFetch failed during capture; \
                     override to false if your solving network can reach challenges.cloudflare.com)"
                        .into(),
                );
            } else {
                notes.push("second.facts.worker_fetch_rejected: false".into());
            }
        }
        let mut effective_type_override = None;
        if let Some(conn) = self.connection {
            if let Some(JsValue::String(effective)) = conn.get("effectiveType") {
                effective_type_override = Some(effective.clone());
            }
            facts.insert("connection".into(), serde_json::to_value(conn)?);
            notes.push("second.facts.connection: from NetworkInformation probe".into());
        } else if self.saw_network_info {
            facts.remove("connection");
            notes.push("second.facts.connection: omitted (all null in capture)".into());
        }
        if let Some(nav) = self.navigator {
            facts.insert("navigator".into(), serde_json::to_value(nav)?);
            notes.push("second.facts.navigator: from WorkerNavigator probe".into());
        }
        if let Some(effective) = effective_type_override
            && let Some(image) = profile
                .pointer_mut("/second/image")
                .and_then(Value::as_object_mut)
        {
            image.insert("effective_type".into(), Value::String(effective));
            notes.push("second.image.effective_type: matched connection.effectiveType".into());
        }
        if let Some(obs) = self.interaction
            && let Some(inter) = profile
                .pointer_mut("/interaction")
                .and_then(Value::as_object_mut)
        {
            inter.insert("checkbox".into(), obs.checkbox);
            if let Some(w) = obs.width {
                inter.insert("width".into(), Value::from(w));
            }
            if let Some(h) = obs.height {
                inter.insert("height".into(), Value::from(h));
            }
            if let Some(dpr) = obs.device_pixel_ratio {
                inter.insert("device_pixel_ratio".into(), Value::from(dpr));
            }
            if let Some(touch) = obs.touch {
                inter.insert("touch".into(), Value::from(touch));
            }
            notes.push("interaction: checkbox and viewport metrics from interaction POST".into());
        }
        Ok(())
    }
}

/// Returns the median of each interval across sessions.
fn median_intervals(sessions: &[Intervals]) -> Option<Intervals> {
    let column = |interval: fn(&Intervals) -> i64| median(sessions.iter().map(interval).collect());
    Some(Intervals {
        initialise: column(|intervals| intervals.initialise)?,
        handoff: column(|intervals| intervals.handoff)?,
        collect: column(|intervals| intervals.collect)?,
        send: column(|intervals| intervals.send)?,
    })
}

/// Reads the value reported for `option`, either from its template field or directly from a
/// forwarded option.
fn reported<'payload>(
    payload: &'payload Payload,
    fields: &[Field],
    state: &ScriptState,
    option: &str,
) -> Option<&'payload JsValue> {
    match fields
        .iter()
        .find(|field| field.option(state) == Some(option))
    {
        Some(field) => payload.get(&field.name),
        None if state.forwarded.iter().any(|key| key == option) => payload.get(option),
        None => None,
    }
}

/// Keeps only host candidates, which name the capture machine by mDNS name, so shared profiles do
/// not reveal its public address. [`crate::stage2::probes::ice::refresh`] reports only these.
fn host_candidates_only(mut media: Measurement) -> Measurement {
    if let Measurement::Observed { snapshot, .. } = &mut media {
        let candidates = &mut snapshot.connection.published_candidates;
        candidates.retain(|candidate| candidate.candidate.as_str().is_some_and(ice::is_host));
    }
    media
}

/// Returns the profile value at the JSON `pointer`. Panics if the path does not exist.
fn section<'profile>(profile: &'profile mut Value, pointer: &str) -> Result<&'profile mut Value> {
    profile
        .pointer_mut(pointer)
        .with_context(|| format!("the profile has no {pointer}"))
}

fn json(value: Option<impl Serialize>) -> Result<Option<Value>> {
    Ok(value.map(serde_json::to_value).transpose()?)
}

/// Returns the median, choosing the upper middle value for an even count.
fn median(mut values: Vec<i64>) -> Option<i64> {
    values.sort_unstable();
    values.get(values.len() / 2).copied()
}

/// Converts a duration to the profile format. Negative durations caused by clock differences become
/// zero.
fn unsigned(duration: i64) -> u32 {
    u32::try_from(duration.max(0)).unwrap_or(u32::MAX)
}

/// A generated device profile and its stored probe answers, validated for use with [`Browser`].
pub struct GeneratedProfile {
    pub profile: Value,
    pub answers: Answers,
    pub notes: Vec<String>,
}

impl GeneratedProfile {
    /// Writes the profile JSON to `output_path` and its answers to `<stem>/answers.json` beside it.
    pub fn write(&self, output_path: impl AsRef<Path>) -> Result<()> {
        let output_path = output_path.as_ref();
        let stem = output_path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("output profile path must have a valid UTF-8 file name")?;
        let parent = output_path.parent().unwrap_or_else(|| Path::new(""));
        let answers_rel = format!("{stem}/answers.json");
        let answers_path = parent.join(&answers_rel);
        if let Some(dir) = answers_path.parent()
            && !dir.as_os_str().is_empty()
        {
            fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        fs::write(&answers_path, serde_json::to_vec_pretty(&self.answers)?)
            .with_context(|| format!("writing {}", answers_path.display()))?;

        let mut profile = self.profile.clone();
        let obj = profile
            .as_object_mut()
            .context("generated profile is not an object")?;
        obj.insert("answers".into(), Value::String(answers_rel));
        obj.remove("challenge_page_answers");
        fs::write(output_path, serde_json::to_vec_pretty(&profile)?)
            .with_context(|| format!("writing {}", output_path.display()))?;
        Ok(())
    }
}

fn ensure_normal_browser_donor(answers: &Answers) -> Result<()> {
    let audit = answers.probes.get(&AUDIT_PROBE).context(
        "capture donor lacks the environment audit required to prove navigator.webdriver=false",
    )?;
    let groups = audit
        .fields
        .get(reference::ENVIRONMENT_AUDIT_GROUPS)
        .and_then(JsValue::as_object)
        .context("capture donor lacks the environment-audit groups")?;
    let group = |name: &str| {
        groups
            .get(name)
            .and_then(JsValue::as_array)
            .is_some_and(|fields| {
                fields
                    .iter()
                    .any(|field| field.as_str() == Some("n.webdriver"))
            })
    };
    // T/F are value categories in the reference audit, not session-specific field names.
    if group("T") {
        bail!(
            "capture donor reports navigator.webdriver=true; recapture with a normal non-automation browser instead of generating a Profile"
        );
    }
    if !group("F") {
        bail!(
            "capture donor lacks explicit navigator.webdriver=false evidence; recapture with a normal non-automation browser"
        );
    }
    Ok(())
}

/// Builds and validates a complete device profile + answers from a capture directory and a base
/// template profile (used for unmeasured settings like TLS/HTTP2 and viewport layout).
pub fn generate(
    capture_dir: impl AsRef<Path>,
    mut base_profile: Value,
    worker_fetch_rejected: Option<bool>,
) -> Result<GeneratedProfile> {
    let recording = Recording::read(capture_dir.as_ref())?;
    let mut notes = transport::fill(&mut base_profile, &recording)?;
    notes.extend(fill(&mut base_profile, std::slice::from_ref(&recording))?);
    if let Some(rejected) = worker_fetch_rejected
        && let Some(facts) = base_profile
            .pointer_mut("/second/facts")
            .and_then(Value::as_object_mut)
    {
        facts.insert("worker_fetch_rejected".into(), Value::Bool(rejected));
        notes.push(format!(
            "second.facts.worker_fetch_rejected: overridden to {rejected}"
        ));
    }
    let answers = recording
        .sessions
        .iter()
        .find_map(|(_, session)| {
            let payload = session.probe_payload().ok()?;
            let source = session.source().ok()?;
            let program = session.program().ok()?;
            Some(Answers::capture(&source, &program, payload))
        })
        .context("no session in the capture directory has a complete probe payload")??;
    ensure_normal_browser_donor(&answers)?;

    let validated_answers: Answers = serde_json::from_value(serde_json::to_value(&answers)?)?;
    Browser::try_new(base_profile.clone(), Some(validated_answers), None)
        .context("validating the generated profile")?;

    Ok(GeneratedProfile {
        profile: base_profile,
        answers,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::capture::traffic::Request;

    fn webdriver_answers(fields: Value) -> Answers {
        let fields = serde_json::json!({ (reference::ENVIRONMENT_AUDIT_GROUPS): fields });
        serde_json::from_value(serde_json::json!({
            "reference": "f60d35ea941bf6cb",
            "probes": {
                AUDIT_PROBE.to_string(): { "duration": 1, "fields": fields }
            },
            "navigator": {}
        }))
        .unwrap()
    }

    #[test]
    fn automation_donor_cannot_become_a_normal_browser_profile() {
        let answers = webdriver_answers(serde_json::json!({
            "T": ["isSecureContext", "n.webdriver"],
            "F": []
        }));
        let error = ensure_normal_browser_donor(&answers).unwrap_err();
        assert!(format!("{error:#}").contains("webdriver=true"));
    }

    #[test]
    fn donor_without_explicit_clean_webdriver_evidence_fails_closed() {
        let answers = webdriver_answers(serde_json::json!({ "T": [], "F": [] }));
        let error = ensure_normal_browser_donor(&answers).unwrap_err();
        assert!(format!("{error:#}").contains("webdriver=false"));
    }

    #[test]
    fn clean_donor_with_webdriver_false_is_accepted() {
        let answers = webdriver_answers(serde_json::json!({
            "T": ["isSecureContext"],
            "F": ["n.webdriver"]
        }));
        ensure_normal_browser_donor(&answers).unwrap();
    }

    #[test]
    fn legacy_manual_profiles_cannot_load_fixed_authorization_credentials() {
        for entry in [
            "authorization: Bearer legacy-bearer-canary",
            "proxy-authorization: Basic legacy-basic-canary",
        ] {
            let mut profile: Value =
                serde_json::from_str(include_str!("../../profiles/chrome-149-linux.json")).unwrap();
            profile
                .pointer_mut("/transport/requests/headers/navigation")
                .and_then(Value::as_array_mut)
                .unwrap()
                .insert(0, Value::from(entry));
            let error = Browser::try_new(profile, None, None)
                .err()
                .unwrap_or_else(|| panic!("legacy fixed `{entry}` was accepted"));
            let error = format!("{error:#}");
            assert!(error.contains("fixed sensitive header"), "{error}");
        }
    }

    #[tokio::test]
    async fn capture_credentials_never_reach_profile_json_or_replayed_requests() {
        const BEARER: &str = "Bearer capture-bearer-canary";
        const BASIC: &str = "Basic capture-basic-canary";
        const CANARIES: [&str; 6] = [
            BEARER,
            BASIC,
            "capture-cookie-canary",
            "capture-cookie2-canary",
            "capture-set-cookie-canary",
            "capture-api-key-canary",
        ];
        let requests = [Request::received(
            "GET",
            "https://example.com/",
            [
                ("sec-ch-ua", "\"Chromium\""),
                ("sec-ch-ua-mobile", "?0"),
                ("sec-ch-ua-platform", "\"Linux\""),
                ("upgrade-insecure-requests", "1"),
                ("user-agent", "Mozilla/5.0"),
                ("accept", "text/html"),
                ("authorization", BEARER),
                ("proxy-authorization", BASIC),
                ("cookie", "session=capture-cookie-canary"),
                ("cookie2", "session=capture-cookie2-canary"),
                ("sec-fetch-site", "none"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-user", "?1"),
                ("sec-fetch-dest", "document"),
                ("accept-encoding", "gzip, deflate, br, zstd"),
                ("accept-language", "en-US,en;q=0.9"),
                ("set-cookie", "session=capture-set-cookie-canary"),
                ("priority", "u=0, i"),
                ("x-api-key", "capture-api-key-canary"),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
        )];
        let mut profile: Value =
            serde_json::from_str(include_str!("../../profiles/chrome-149-linux.json")).unwrap();
        fill_headers(&mut profile, Headers::observe(&requests), &mut Vec::new()).unwrap();

        let expected = [
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "upgrade-insecure-requests: 1",
            "user-agent",
            "accept: text/html",
            "sec-fetch-site: none",
            "sec-fetch-mode: navigate",
            "sec-fetch-user: ?1",
            "sec-fetch-dest: document",
            "accept-encoding: gzip, deflate, br, zstd",
            "accept-language: en-US,en;q=0.9",
            "priority: u=0, i",
        ];
        assert_eq!(
            profile.pointer("/transport/requests/headers/navigation"),
            Some(&Value::from(expected))
        );
        let json = serde_json::to_string(&profile).unwrap();
        for canary in CANARIES {
            assert!(!json.contains(canary), "profile contains {canary:?}");
        }

        let browser = Browser::try_new(profile, None, None).unwrap();
        let client = browser.inspection_client().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buffer = [0; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).await.unwrap();
                assert_ne!(read, 0, "client closed before sending request headers");
                head.extend_from_slice(&buffer[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(head).unwrap()
        });
        let url = Url::parse(&format!("http://{address}/replay")).unwrap();
        crate::http::get(&client, &url).await.unwrap();
        let request = server.await.unwrap().to_ascii_lowercase();
        for canary in CANARIES {
            assert!(
                !request.contains(&canary.to_ascii_lowercase()),
                "replayed request contains {canary:?}: {request}"
            );
        }
        let names: Vec<&str> = request
            .split("\r\n")
            .skip(1)
            .take_while(|line| !line.is_empty())
            .map(|line| line.split_once(':').unwrap().0)
            .filter(|name| *name != "host")
            .collect();
        assert_eq!(
            names,
            [
                "sec-ch-ua",
                "sec-ch-ua-mobile",
                "sec-ch-ua-platform",
                "upgrade-insecure-requests",
                "user-agent",
                "accept",
                "sec-fetch-site",
                "sec-fetch-mode",
                "sec-fetch-user",
                "sec-fetch-dest",
                "accept-encoding",
                "accept-language",
                "priority",
            ]
        );
    }
}
