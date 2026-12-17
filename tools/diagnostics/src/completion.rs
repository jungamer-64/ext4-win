//! A bounded control-flow proof of direct IRP context capture, marker installation and restore.
//!
//! Unknown instructions in a capture region fail closed. Aliases and indirect calls remain
//! outside this diagnostic, and this analysis does not prove runtime Filter Manager behavior.
use crate::invalid;
use alloc::collections::{BTreeMap, BTreeSet};
use serde_json::{Value, json};
use std::io;

/// One source-located instruction retained for evidence.
#[derive(Debug)]
struct Instruction<'source> {
    /// One-based artifact line number.
    line: usize,
    /// Trimmed IR spelling borrowed from the artifact snapshot.
    text: &'source str,
}
/// A function with stable ordered block identity and explicit branches.
#[derive(Debug)]
struct Function<'source> {
    /// LLVM symbol.
    name: String,
    /// First block, including an implicit entry block.
    entry: String,
    /// Ordered instruction sequences keyed by block identity.
    blocks: BTreeMap<String, Vec<Instruction<'source>>>,
}
/// Recognized instructions relevant to the context protocol.
#[derive(Debug)]
enum Operation {
    /// Capture of the prior marker.
    Capture(String),
    /// Marker write.
    Set(String),
    /// Nullness predicate.
    Compare(String, String, bool),
    /// Native completion of one IRP.
    Complete(String),
    /// Unconditional branch.
    Jump(String),
    /// Conditional branch on a previously established predicate.
    Branch(String, String, String),
    /// Instruction outside this model.
    Unknown,
}

/// Fully parses each function before selecting which completed functions to keep.
/// Instruction text borrows the trimmed source; standalone comments never reach the selector.
/// # Errors
/// Rejects unsupported or unterminated definitions, duplicate block labels and line overflow.
fn parse(text: &str, retain: impl Fn(&Function<'_>) -> bool) -> io::Result<Vec<Function<'_>>> {
    let mut functions = Vec::new();
    let mut current: Option<Function<'_>> = None;
    let mut block = String::from("entry");
    for (index, line) in text.lines().enumerate() {
        let line_number = index
            .checked_add(1)
            .ok_or_else(|| invalid("IR line overflow"))?;
        if line.starts_with("define ") {
            if current.is_some() || !line.trim_end().ends_with('{') {
                return Err(invalid("unsupported function definition"));
            }
            let name = line
                .split_once('@')
                .and_then(|(_, tail)| tail.split_once('('))
                .map(|(name, _)| name)
                .ok_or_else(|| invalid("unsupported function symbol"))?;
            block = "entry".into();
            current = Some(Function {
                name: name.into(),
                entry: block.clone(),
                blocks: BTreeMap::new(),
            });
        } else if line == "}" {
            if let Some(function) = current.take()
                && retain(&function)
            {
                functions.push(function);
            }
        } else if let Some(function) = &mut current {
            if let Some((label, _)) = line
                .split_once(':')
                .filter(|(label, _)| !label.is_empty() && !label.contains(char::is_whitespace))
            {
                block = label.into();
                if function.blocks.is_empty() {
                    function.entry = block.clone();
                }
                if function.blocks.insert(block.clone(), Vec::new()).is_some() {
                    return Err(invalid("duplicate IR basic block"));
                }
            } else if !line.trim().is_empty() && !line.trim_start().starts_with(';') {
                let instruction = Instruction {
                    line: line_number,
                    text: line.trim(),
                };
                if let Some(sequence) = function.blocks.get_mut(block.as_str()) {
                    sequence.push(instruction);
                } else {
                    // The first instruction of an implicit entry is the only miss.
                    function
                        .blocks
                        .entry(block.clone())
                        .or_default()
                        .push(instruction);
                }
            }
        }
    }
    if current.is_some() {
        return Err(invalid("unterminated IR function"));
    }
    Ok(functions)
}

/// Exact callee prefix for capturing the current marker.
const CAPTURE_CALLEE: &str = "@IoGetTopLevelIrp(";
/// Exact callee prefix for installing or restoring a marker.
const SET_CALLEE: &str = "@IoSetTopLevelIrp(";
/// Exact callee prefix for submitting an IRP completion.
const COMPLETE_CALLEE: &str = "@wdk_sys_IoCompleteRequest(";

/// Probes a retained line for a `call` or `invoke` word and the callee prefix.
/// This counts candidate sites before [`operation`] checks the supported instruction form.
fn calls(text: &str, callee: &'static str) -> bool {
    text.split_whitespace()
        .any(|word| matches!(word, "call" | "invoke"))
        && text.contains(callee)
}
/// Reads a `null` or `%` value from the first `ptr` argument after the callee prefix.
fn operand(text: &str, callee: &'static str) -> Option<String> {
    let (_, arguments) = text.split_once(callee)?;
    let first = arguments.split([',', ')']).next()?;
    if !first.trim_start().starts_with("ptr ") {
        return None;
    }
    first
        .split_whitespace()
        .last()
        .filter(|word| *word == "null" || word.starts_with('%'))
        .map(str::to_owned)
}
/// An irrelevant function cannot contribute a capture or a completion site. Keep all
/// instructions for either exact probe, and conservatively keep any retained invoke.
fn retain_for_completion(function: &Function<'_>) -> bool {
    function.blocks.values().flatten().any(|instruction| {
        let text = instruction.text;
        (text.contains(CAPTURE_CALLEE) && calls(text, CAPTURE_CALLEE))
            || (text.contains(COMPLETE_CALLEE) && calls(text, COMPLETE_CALLEE))
            || (text.contains("invoke") && text.split_whitespace().any(|word| word == "invoke"))
    })
}

/// Converts the supported context instructions into explicit semantic operations.
fn operation(text: &str) -> Operation {
    if calls(text, CAPTURE_CALLEE) {
        return text
            .split_once(" = ")
            .filter(|(_, call)| call.contains(" ptr @IoGetTopLevelIrp()"))
            .map(|(value, _)| Operation::Capture(value.into()))
            .unwrap_or(Operation::Unknown);
    }
    if calls(text, SET_CALLEE) {
        return operand(text, SET_CALLEE)
            .filter(|_| text.contains("call void @IoSetTopLevelIrp"))
            .map(Operation::Set)
            .unwrap_or(Operation::Unknown);
    }
    if calls(text, COMPLETE_CALLEE) {
        return operand(text, COMPLETE_CALLEE)
            .filter(|_| text.contains("call void @wdk_sys_IoCompleteRequest"))
            .map(Operation::Complete)
            .unwrap_or(Operation::Unknown);
    }
    // Comparison and branch recognition only models the required prefix, not trailing metadata.
    if let Some((value, comparison)) = text.split_once(" = icmp ") {
        let mut words = comparison.split_whitespace();
        let prefix = (words.next(), words.next(), words.next(), words.next());
        if let (Some(comparison @ ("eq" | "ne")), Some("ptr"), Some(pointer), Some(null)) = prefix
            && null.trim_end_matches(',') == "null"
        {
            return Operation::Compare(
                value.into(),
                pointer.trim_end_matches(',').into(),
                comparison == "eq",
            );
        }
    }
    let mut words = text.split_whitespace();
    let prefix = (words.next(), words.next(), words.next());
    match prefix {
        (Some("br"), Some("label"), Some(target)) => {
            Operation::Jump(target.trim_start_matches('%').trim_end_matches(',').into())
        }
        (Some("br"), Some("i1"), Some(predicate)) => {
            let (Some("label"), Some(yes), Some("label"), Some(no)) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                return Operation::Unknown;
            };
            Operation::Branch(
                predicate.trim_end_matches(',').into(),
                yes.trim_start_matches('%').trim_end_matches(',').into(),
                no.trim_start_matches('%').trim_end_matches(',').into(),
            )
        }
        _ => Operation::Unknown,
    }
}

/// Checks both possible initial contexts with finite instruction traversal and bypass analysis.
/// # Errors
/// Propagates IR parsing errors and rejects a zero or exhausted budget, unsupported protocol
/// steps or control flow, and missing or incompletely covered completion sites.
pub(crate) fn check(text: &str, budget: usize) -> io::Result<Value> {
    if budget == 0 {
        return Err(invalid("block budget must be positive"));
    }
    let mut sites = BTreeSet::new();
    let mut covered = BTreeSet::new();
    let mut evidence = Vec::new();
    // Complete structural parsing of the whole artifact before traversing any capture.
    for function in parse(text, retain_for_completion)? {
        for (label, sequence) in &function.blocks {
            for (position, instruction) in sequence.iter().enumerate() {
                if calls(instruction.text, COMPLETE_CALLEE) {
                    sites.insert(instruction.line);
                }
                if !calls(instruction.text, CAPTURE_CALLEE) {
                    continue;
                }
                let Operation::Capture(previous) = operation(instruction.text) else {
                    return Err(invalid("unsupported context capture"));
                };
                let mut region = BTreeSet::from([label.clone()]);
                for initially_null in [true, false] {
                    let mut marker = previous.clone();
                    let mut predicates = BTreeMap::new();
                    let mut visited = BTreeSet::new();
                    let mut next = (
                        label.clone(),
                        position
                            .checked_add(1)
                            .ok_or_else(|| invalid("instruction overflow"))?,
                    );
                    'walk: loop {
                        if visited.len() >= budget || !visited.insert(next.clone()) {
                            return Err(invalid("cycle or block budget exhausted"));
                        }
                        region.insert(next.0.clone());
                        let block = function
                            .blocks
                            .get(&next.0)
                            .ok_or_else(|| invalid("unknown branch target"))?;
                        for (index, candidate) in block.iter().enumerate().skip(next.1) {
                            match operation(candidate.text) {
                                Operation::Compare(predicate, pointer, equals)
                                    if pointer == previous =>
                                {
                                    predicates.insert(predicate, initially_null == equals);
                                }
                                Operation::Set(value) => marker = value,
                                Operation::Complete(irp) => {
                                    if marker.as_str()
                                        != if initially_null {
                                            irp.as_str()
                                        } else {
                                            previous.as_str()
                                        }
                                    {
                                        return Err(invalid("incorrect completion marker"));
                                    }
                                    let following = block
                                        .get(
                                            index
                                                .checked_add(1)
                                                .ok_or_else(|| invalid("instruction overflow"))?,
                                        )
                                        .ok_or_else(|| {
                                            invalid("missing immediate context restoration")
                                        })?;
                                    if !matches!(operation(following.text), Operation::Set(value) if value == previous)
                                    {
                                        return Err(invalid(
                                            "missing immediate context restoration",
                                        ));
                                    }
                                    covered.insert(candidate.line);
                                    evidence.push(json!({"function": function.name, "capture_line": instruction.line, "completion_line": candidate.line,
                                        "restore_line": following.line, "initial_context": if initially_null { "null" } else { "existing" }}));
                                    break 'walk;
                                }
                                Operation::Jump(target) => {
                                    next = (target, 0);
                                    continue 'walk;
                                }
                                Operation::Branch(predicate, yes, no) => {
                                    let selected = *predicates
                                        .get(&predicate)
                                        .ok_or_else(|| invalid("unmodeled branch predicate"))?;
                                    next = (if selected { yes } else { no }, 0);
                                    continue 'walk;
                                }
                                _ => {
                                    return Err(invalid(format!(
                                        "unmodeled instruction at line {}: {}",
                                        candidate.line, candidate.text
                                    )));
                                }
                            }
                        }
                        return Err(invalid("incomplete control flow after capture"));
                    }
                }
                region.remove(label);
                if region.contains(&function.entry) {
                    return Err(invalid("function entry bypasses context capture"));
                }
                for (predecessor, block) in &function.blocks {
                    let enters = block
                        .iter()
                        .any(|candidate| match operation(candidate.text) {
                            Operation::Jump(target) => region.contains(&target),
                            Operation::Branch(_, yes, no) => {
                                region.contains(&yes) || region.contains(&no)
                            }
                            _ => false,
                        });
                    if enters
                        && (predecessor != label && !region.contains(predecessor)
                            || block.iter().enumerate().any(|(index, candidate)| {
                                (predecessor != label || index > position)
                                    && calls(candidate.text, COMPLETE_CALLEE)
                            }))
                    {
                        return Err(invalid("control flow bypasses context capture"));
                    }
                }
            }
        }
    }
    if sites.is_empty() || sites != covered {
        return Err(invalid("missing or unprotected native completion sites"));
    }
    Ok(
        json!({"completion_sites": sites.len(), "paths": evidence.len(), "evidence": evidence,
        "scope": "Generated IR direct completion context capture/install/restore; aliases, indirect calls and live behavior are unverified."}),
    )
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;

    const MIXED_FUNCTIONS: &str = r#"declare ptr @IoGetTopLevelIrp()
declare void @IoSetTopLevelIrp(ptr)
declare void @wdk_sys_IoCompleteRequest(ptr, i8)
declare void @wdk_sys_IoCompleteRequest_wrapper(ptr, i8)
declare void @may_raise()
declare i32 @__gxx_personality_v0(...)

define i32 @noise_before(i32 %seed) {
entry:
 %value = add i32 %seed, 1
 br label %exit
exit:
 ret i32 %value
}

define void @zeta(ptr %irp) {
entry:
 %previous = tail call ptr @IoGetTopLevelIrp()
 %predicate = icmp eq ptr %previous, null
 br i1 %predicate, label %install, label %submit
install:
 tail call void @IoSetTopLevelIrp(ptr %irp)
 br label %submit
submit:
 tail call void @wdk_sys_IoCompleteRequest(ptr %irp, i8 0)
 tail call void @IoSetTopLevelIrp(ptr %previous)
 ret void
}

define void @noise_middle(ptr %irp) {
entry:
 call void @wdk_sys_IoCompleteRequest_wrapper(ptr %irp, i8 0)
 ret void
}

define void @unrelated_invoke() personality ptr @__gxx_personality_v0 {
entry:
 invoke void @may_raise() to label %normal unwind label %handler
normal:
 ret void
handler:
 %exception = landingpad { ptr, i32 } cleanup
 resume { ptr, i32 } %exception
}

define void @alpha(ptr %irp) {
entry:
 %previous = tail call ptr @IoGetTopLevelIrp()
 %predicate = icmp ne ptr %previous, null
 br i1 %predicate, label %submit, label %install
install:
 tail call void @IoSetTopLevelIrp(ptr %irp)
 br label %submit
submit:
 tail call void @wdk_sys_IoCompleteRequest(ptr %irp, i8 0)
 tail call void @IoSetTopLevelIrp(ptr %previous)
 ret void
}

define i32 @noise_after(i32 %seed) {
entry:
 %value = xor i32 %seed, 1
 ret i32 %value
}
"#;

    /// Closed unrelated functions no longer occupy the retained table; an invoke is kept.
    #[test]
    fn completion_parser_retains_probe_and_invoke_functions() -> io::Result<()> {
        let all = parse(MIXED_FUNCTIONS, |_| true)?;
        let retained = parse(MIXED_FUNCTIONS, retain_for_completion)?;
        let shape = |functions: &[Function<'_>]| {
            (
                functions.len(),
                functions
                    .iter()
                    .map(|function| function.blocks.len())
                    .sum::<usize>(),
                functions
                    .iter()
                    .flat_map(|function| function.blocks.values())
                    .map(Vec::len)
                    .sum::<usize>(),
            )
        };
        assert_eq!(shape(&all), (6, 13, 27));
        assert_eq!(shape(&retained), (3, 9, 20));
        assert_eq!(
            retained
                .iter()
                .map(|function| function.name.as_str())
                .collect::<Vec<_>>(),
            ["zeta", "unrelated_invoke", "alpha"]
        );
        Ok(())
    }

    /// Evidence keeps source lines and encounter order across unrelated functions.
    #[test]
    fn completion_report_keeps_multifunction_evidence_order() -> io::Result<()> {
        let report = check(MIXED_FUNCTIONS, 64)?;
        assert_eq!(
            report,
            json!({
                "completion_sites": 2,
                "paths": 4,
                "evidence": [
                    {"function": "zeta", "capture_line": 18, "completion_line": 25, "restore_line": 26, "initial_context": "null"},
                    {"function": "zeta", "capture_line": 18, "completion_line": 25, "restore_line": 26, "initial_context": "existing"},
                    {"function": "alpha", "capture_line": 48, "completion_line": 55, "restore_line": 56, "initial_context": "null"},
                    {"function": "alpha", "capture_line": 48, "completion_line": 55, "restore_line": 56, "initial_context": "existing"}
                ],
                "scope": "Generated IR direct completion context capture/install/restore; aliases, indirect calls and live behavior are unverified."
            })
        );
        Ok(())
    }

    /// A well-formed function that only completes still contributes an uncovered site.
    #[test]
    fn completion_parser_keeps_completion_only_function() -> io::Result<()> {
        let source = [
            MIXED_FUNCTIONS,
            r#"
define void @completion_only(ptr %irp) {
entry:
 tail call void @wdk_sys_IoCompleteRequest(ptr %irp, i8 0)
 ret void
}
"#,
        ]
        .concat();
        let retained = parse(&source, retain_for_completion)?;
        assert_eq!(
            retained.last().map(|function| function.name.as_str()),
            Some("completion_only")
        );
        let error = check(&source, 64)
            .err()
            .ok_or_else(|| invalid("expected one uncovered site"))?;
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "missing or unprotected native completion sites"
        );
        Ok(())
    }

    /// Retained instructions are the original trimmed slices and keep their source locations.
    #[test]
    fn parsed_instructions_borrow_the_snapshot() -> io::Result<()> {
        let ir = [
            "define void @zeta() {",
            "start:",
            " ; ordinary comment",
            " \tbr label %done\t ",
            "done:",
            "\tret void  ",
            "}",
            "define void @alpha() {",
            "",
            "  %value = add i32 1, 2",
            "  ret void",
            "}",
        ]
        .join("\r\n");
        let functions = parse(&ir, |_| true)?;
        let [first, second] = functions.as_slice() else {
            return Err(invalid("expected two functions"));
        };
        assert_eq!(
            (first.name.as_str(), first.entry.as_str()),
            ("zeta", "start")
        );
        assert_eq!(
            (second.name.as_str(), second.entry.as_str()),
            ("alpha", "entry")
        );
        for (function, label, locations) in [
            (first, "start", [(3, 4)].as_slice()),
            (first, "done", [(5, 6)].as_slice()),
            (second, "entry", [(9, 10), (10, 11)].as_slice()),
        ] {
            let sequence = function
                .blocks
                .get(label)
                .ok_or_else(|| invalid("expected instruction block"))?;
            assert_eq!(sequence.len(), locations.len());
            for (instruction, &(index, line)) in sequence.iter().zip(locations) {
                let source = ir
                    .lines()
                    .nth(index)
                    .ok_or_else(|| invalid("expected source line"))?;
                assert_eq!(instruction.line, line);
                assert!(core::ptr::eq(instruction.text, source.trim()));
            }
        }
        Ok(())
    }

    #[test]
    fn operation_recognizes_prefixes_with_ir_metadata() {
        for (line, equals) in [
            ("%same = icmp eq ptr %previous, null, !annotation !1", true),
            (
                "%same = icmp ne\tptr\t%previous, null ; comparison note",
                false,
            ),
        ] {
            assert!(matches!(
                operation(line),
                Operation::Compare(value, pointer, actual)
                    if value == "%same" && pointer == "%previous" && actual == equals
            ));
        }

        assert!(matches!(
            operation("br label %exit, !annotation !1"),
            Operation::Jump(target) if target == "exit"
        ));
        assert!(matches!(
            operation("br i1 %pick, label %first, label %second, !prof !7"),
            Operation::Branch(predicate, yes, no)
                if predicate == "%pick" && yes == "first" && no == "second"
        ));
        assert!(matches!(
            operation("ret void ; ordinary terminator"),
            Operation::Unknown
        ));
    }

    /// Both forms count as candidate sites; only the direct `call` models a completion.
    #[test]
    fn completion_probe_preserves_exact_call_and_invoke_recognition() {
        let call = "tail call void @wdk_sys_IoCompleteRequest(ptr noundef %irp, i8 0)";
        let invoke = "invoke void @wdk_sys_IoCompleteRequest(ptr %irp, i8 0) to label %ok unwind label %cleanup";
        for instruction in [call, invoke] {
            assert!(calls(instruction, COMPLETE_CALLEE));
            assert_eq!(
                operand(instruction, COMPLETE_CALLEE).as_deref(),
                Some("%irp")
            );
        }
        assert!(matches!(operation(call), Operation::Complete(irp) if irp == "%irp"));
        assert!(matches!(operation(invoke), Operation::Unknown));
        assert!(!calls(
            "call void @wdk_sys_IoCompleteRequest_wrapper(ptr %irp, i8 0)",
            COMPLETE_CALLEE
        ));
        assert!(!calls(
            "declare void @wdk_sys_IoCompleteRequest(ptr, i8)",
            COMPLETE_CALLEE
        ));
    }

    /// Tests both initial contexts and independently malformed protocol paths.
    #[test]
    fn completion_paths() -> io::Result<()> {
        let ir = "define void @complete(ptr %irp) {\nentry:\n %previous = tail call noundef ptr @IoGetTopLevelIrp() #0\n %is_null = icmp eq ptr %previous, null\n br i1 %is_null, label %install, label %complete\ninstall:\n tail call void @IoSetTopLevelIrp(ptr noundef nonnull %irp) #0\n br label %complete\ncomplete:\n tail call void @wdk_sys_IoCompleteRequest(ptr noundef nonnull %irp, i8 0) #0\n tail call void @IoSetTopLevelIrp(ptr noundef %previous) #0\n ret void\n}\n";
        assert_eq!(check(ir, 64)?.get("paths"), Some(&json!(2)));
        assert!(check(&ir.replace("ptr noundef %previous", "ptr null"), 64).is_err());
        assert!(check(&ir.replace("br label %complete", "br label %install"), 64).is_err());
        assert!(check(ir, 1).is_err());
        assert!(check(&ir.replace(" ret void", " br label %complete"), 64).is_err());
        Ok(())
    }
}
