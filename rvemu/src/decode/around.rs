// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Collects the instructions around some address (usually `pc`) for debug dumps, and does
//! heuristic-based best-effort backwards disassembly.

use super::decoder::instr_len;
use crate::uint::fit::FitFrom;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineKind {
    /// The parcels of an instruction, in memory order.
    Instr(Vec<u16>),
    /// The parcels of an instruction that has been cut short, in memory order.
    Truncated(Vec<u16>),
    /// Only used for the line at `pc`.
    NotExecutable,
    /// Only used for the line at `pc`.
    Misaligned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub addr: u64,
    pub kind: LineKind,
    /// Whether the backward guess for this line is uncertain. Also best-effort; in rare cases, an
    /// incorrect guess may not be marked uncertain.
    pub uncertain: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Around {
    /// Lines in address order.
    pub lines: Vec<Line>,
    /// Index of the line at `pc` in `lines`.
    pub pc_index: usize,
    /// Whether the lines before `pc` stopped for a reason other than hitting unfetchable memory
    /// (the `before` limit, or the guess failing).
    pub more_before: bool,
    /// Whether the lines after `pc` stopped for a reason other than hitting unfetchable memory (the
    /// `after` limit).
    pub more_after: bool,
}

/// Collects up to `before` instructions before `pc`, the one at `pc`, and up to `after` after it.
/// `fetch` is used to read one executable parcel, and returns `None` if it can't be fetched.
///
/// Backwards decoding with the C extension is ambiguous and has to use heuristic-based guessing;
/// backwards decoding without the C extension or forwards decoding is exact.
pub fn around(
    fetch: impl Fn(u64) -> Option<u16>,
    pc: u64,
    has_c: bool,
    before: usize,
    after: usize,
) -> Around {
    let ialign = if has_c { 2 } else { 4 };
    if !pc.is_multiple_of(ialign) {
        return Around {
            lines: vec![Line {
                addr: pc,
                kind: LineKind::Misaligned,
                uncertain: false,
            }],
            pc_index: 0,
            more_before: false,
            more_after: false,
        };
    }

    let (mut lines, more_before) = if has_c {
        backward_c(&fetch, pc, before)
    } else {
        backward_no_c(&fetch, pc, before)
    };
    let pc_index = lines.len();

    let mut more_after = false;
    let mut next = Some(pc);
    for i in 0..=after {
        let Some(addr) = next else { break };
        let kind = match fetch_instr(&fetch, addr, has_c) {
            Some(kind) => kind,
            None if i == 0 => LineKind::NotExecutable,
            None => break,
        };
        next = match &kind {
            LineKind::Instr(p) => addr.checked_add(2 * u64::fit_from(p.len())),
            _ => None,
        };
        lines.push(Line {
            addr,
            kind,
            uncertain: false,
        });
        if i == after {
            more_after = next.is_some_and(|a| fetch(a).is_some());
        }
    }

    Around {
        lines,
        pc_index,
        more_before,
        more_after,
    }
}

fn parcel_len(first: u16, has_c: bool) -> usize {
    if has_c {
        // reserved lengths take up one parcel, like in split_instrs
        instr_len(first).map_or(1, usize::from)
    } else {
        2
    }
}

fn fetch_instr(fetch: impl Fn(u64) -> Option<u16>, addr: u64, has_c: bool) -> Option<LineKind> {
    let first = fetch(addr)?;
    let len = parcel_len(first, has_c);
    let mut parcels = Vec::with_capacity(len);
    parcels.push(first);
    for i in 1..len {
        // len <= 11
        let p = addr.checked_add(2 * u64::fit_from(i)).and_then(&fetch);
        match p {
            Some(p) => parcels.push(p),
            None => return Some(LineKind::Truncated(parcels)),
        }
    }
    Some(LineKind::Instr(parcels))
}

fn backward_no_c(fetch: impl Fn(u64) -> Option<u16>, pc: u64, before: usize) -> (Vec<Line>, bool) {
    let whole = |addr: u64| match fetch_instr(&fetch, addr, false) {
        Some(LineKind::Instr(p)) => Some(p),
        _ => None,
    };

    let mut lines = Vec::new();
    let mut addr = pc;
    while lines.len() < before {
        let Some((a, p)) = addr.checked_sub(4).and_then(|a| whole(a).map(|p| (a, p))) else {
            break;
        };
        addr = a;
        lines.push(Line {
            addr,
            kind: LineKind::Instr(p),
            uncertain: false,
        });
    }
    lines.reverse();
    let more = lines.len() == before && addr.checked_sub(4).and_then(whole).is_some();
    (lines, more)
}

struct Start {
    bounds: Vec<usize>,
}

/// As the doc comment of [`around`] mentions, backwards decoding with the C extension is ambiguous
/// and has to use heuristic-based guessing.
///
/// The algorithm here uses a "voting" approach, starting from several points and eliminating
/// worse-looking options. Begin with every 2-byte-aligned *start* in some *window* `[pc - 2W, pc)`,
/// cutting off the low end early if a parcel can't be fetched. Consider this example with `W = 4`,
/// with a 16-bit instruction, a 32-bit instruction, and a 16-bit instruction below `pc`:
/// ```text
/// index   0      1      2      3      | 4
/// parcel  C      W_LO   W_HI   C      | -
/// addr    pc-8   pc-6   pc-4   pc-2   | pc
/// start   s0     s1     s2     s3     | -
/// len     1      2      ?      1      | -
/// ```
///
/// For each start, keep decoding the instruction length and stepping forward that many bytes until
/// you've stepped out of the window, discarding ones that overshoot `pc`, and note down all of the
/// produced "instruction boundaries", closest to `pc` first. Depending on whether `W_HI` happens to
/// have low bits `11` or not, making it look like the start of a 32-bit instruction vs a 16-bit
/// instruction, the four starts above produce:
///
/// | start | walk                         | produced instruction boundaries |
/// | ----- | ---------------------------- | ------------------------------- |
/// | s0    | 0 -> 1 -> 3 -> 4             | [3, 1, 0]                       |
/// | s1    | 1 -> 3 -> 4                  | [3, 1]                          |
/// | s2    | either 2 -> 3 -> 4 or 2 -> 4 | either [3, 2] or [2]            |
/// | s3    | 3 -> 4                       | [3]                             |
///
/// Next, walk all the lists in step, from depth 0 (nearest to `pc`) outward, having the starts cast
/// "votes" at each depth. Starts with losing votes are discarded (on a tie, the vote of the
/// earliest start wins, since it had more time to resync); if there was a losing vote that wasn't
/// the start itself, the instruction boundary in the result is marked as uncertain.
///
/// Let's look at the "s2 decoded as 16-bit" case first.
/// - Depth 0: the votes are for 3, 3, 3, and 3 respectively, which is unanimous, so there is
///   certainly an instruction at index 3.
/// - Depth 1: s3 only goes up to depth 0, and the other three vote for 1, 1, and 2 respectively.
///   Index 1 wins; if at least one start voted for an index that isn't itself or the majority, this
///   would be an uncertain decision, but the only vote for 2 is s2, i.e. itself, so there is
///   certainly an instruction at index 1. s2 is discarded.
/// - Depth 2: s1 only goes up to depth 1; s0 remains, voting for 0. This is trivially a unanimous
///   vote, so there is certainly an instruction at index 0.
///
/// As such, the final list of instruction boundaries is [0, 1, 3], and there are no uncertainties.
/// The "s2 decoded as start of a 32-bit" case is similar, except that at depth 0, s2 votes for
/// itself, and index 3 still wins the vote, and it's still not marked as uncertain because the
/// losing votes are all self-votes.
///
/// Here's an example where an uncertainty happens (`W = 5`; suppose s2 and s4 decode as 32-bit and
/// 16-bit respectively):
/// ```text
/// index   0      1      2      3      4      | 5
/// parcel  C      W_LO   W_HI   W_LO   W_HI   | -
/// addr    pc-10  pc-8   pc-6   pc-4   pc-2   | pc
/// start   s0     s1     s2     s3     s4     | -
/// len     1      2      2      2      1      | -
/// ```
///
/// | start | walk             | produced instruction boundaries |
/// | ----- | ---------------- | ------------------------------- |
/// | s0    | 0 -> 1 -> 3 -> 5 | [3, 1, 0]                       |
/// | s1    | 1 -> 3 -> 5      | [3, 1]                          |
/// | s2    | 2 -> 4 -> 5      | [4, 2]                          |
/// | s3    | 3 -> 5           | [3]                             |
/// | s4    | 4 -> 5           | [4]                             |
///
/// - Depth 0 votes: 3, 3, 4, 3, 4; there is one losing vote that is not a self-vote (s2 votes for
///   index 4), so the winner (index 3) is uncertain. s2 and s4 are discarded.
/// - Depth 1 votes: 1, 1 (s3 only goes up to depth 0).
/// - Depth 2 votes: 0.
///
/// The final list of instruction boundaries is [0, 1, 3], with 3 marked uncertain.
///
/// And here's an example demonstrating the property of a walk from a start to "resync" itself to
/// correctness even if it starts off wrong, as long as the data is well-formed, as well as a
/// particular limitation of it. Suppose s0 and s3 here both decode as 32-bit:
/// ```text
/// index   0      1      2      3      | 4
/// parcel  W_HI   C      W_LO   W_HI   | -
/// addr    pc-8   pc-6   pc-4   pc-2   | pc
/// start   s0     s1     s2     s3     | -
/// len     2      1      2      2      | -
/// ```
///
/// | start | walk        | produced instruction boundaries |
/// | ----- | ----------- | ------------------------------- |
/// | s0    | 0 -> 2 -> 4 | [2, 0]                          |
/// | s1    | 1 -> 2 -> 4 | [2, 1]                          |
/// | s2    | 2 -> 4      | [2]                             |
/// | s3    | 3 -> 5      | (discarded)                     |
///
/// Notice how s0 gets back on a correct instruction boundary pretty much immediately, once it hits
/// index 2. If s0 had decoded as 16-bit instead, it would still correct itself by hitting a correct
/// instruction boundary with 0 -> 1.
///
/// Additionally, notice how this produces instruction boundaries [0, 2], which is wrong and not
/// even marked uncertain; 0 is the high half of an instruction outside the window, and a real
/// instruction at index 1 is missed. At depth 1, the votes are 0, 1 from s0 and s1; 0 wins by the
/// tiebreak rule, and s1's vote for 1 is a self-vote, so it's not counted as an uncertainty.
/// Instruction boundaries far down the window don't get votes from any start other than the one
/// beginning there, so if the window was cut short by the size cap (see below), scenarios like this
/// are possible.
///
/// In practice, there is extra slack reserved in the window for specifically the region where
/// instruction boundaries don't have much backing to them, and if the window was cut short by
/// unfetchable memory, the start of the fetchable region is usually the real start of the code, not
/// midway through an instruction. The default choice of `W` is `2 * before + 16`, leaving 16
/// parcels of slack even if every instruction covered by `before` is 32-bit.
fn backward_c(fetch: impl Fn(u64) -> Option<u16>, pc: u64, before: usize) -> (Vec<Line>, bool) {
    let max_window = before.saturating_mul(2).saturating_add(16);

    let mut window = Vec::new();
    let mut lowest = pc;
    while window.len() < max_window {
        let Some(p) = lowest.checked_sub(2).and_then(|a| fetch(a).map(|p| (a, p))) else {
            break;
        };
        lowest = p.0;
        window.push(p.1);
    }
    window.reverse();
    if window.is_empty() {
        return (Vec::new(), false);
    }

    let mut starts: Vec<Start> = (0..window.len())
        .filter_map(|s| {
            let mut bounds = Vec::new();
            let mut i = s;
            while i < window.len() {
                bounds.push(i);
                i += parcel_len(window[i], true);
            }
            bounds.reverse();
            (i == window.len()).then_some(Start { bounds })
        })
        .collect();

    let addr_of = |i: usize| lowest + 2 * u64::fit_from(i);
    let mut lines = Vec::new();
    let mut end = window.len();
    for depth in 0..before {
        let reaching = || starts.iter().filter_map(|s| s.bounds.get(depth).copied());
        let count = |b: usize| reaching().filter(|&c| c == b).count();
        let reaching_vec: Vec<usize> = reaching().collect();
        let Some(&chosen) = reaching_vec.iter().rev().max_by_key(|&&b| count(b)) else {
            break;
        };
        let uncertain = starts.iter().any(|s| {
            s.bounds.get(depth).is_some_and(|&b| b != chosen) && depth + 1 < s.bounds.len()
        });
        starts.retain(|s| s.bounds.get(depth).is_none_or(|&b| b == chosen));

        lines.push(Line {
            addr: addr_of(chosen),
            kind: LineKind::Instr(window[chosen..end].to_vec()),
            uncertain,
        });
        end = chosen;
    }
    lines.reverse();

    let more = (lines.is_empty() && before > 0 && starts.is_empty())
        || starts.iter().any(|s| s.bounds.len() > lines.len())
        || lowest.checked_sub(2).and_then(&fetch).is_some();
    (lines, more)
}

// ----------------------------------------------------------------------------
// tests
#[cfg(test)]
mod tests {
    use super::*;

    /// Fake memory holding `parcels` starting at `base`, with everything else unfetchable.
    fn mem(base: u64, parcels: &[u16]) -> impl Fn(u64) -> Option<u16> {
        move |a| {
            let i = usize::try_from(a.checked_sub(base)? / 2).ok()?;
            (a % 2 == 0).then(|| parcels.get(i).copied()).flatten()
        }
    }

    fn dump(ar: &Around) -> Vec<(u64, &LineKind, bool)> {
        ar.lines
            .iter()
            .map(|l| (l.addr, &l.kind, l.uncertain))
            .collect()
    }

    fn instr(p: &[u16]) -> LineKind {
        LineKind::Instr(p.to_vec())
    }

    // c.li x10, 0
    const C: u16 = 0x4501;
    // addi x10, x11, 0 (low, high)
    const W_LO: u16 = 0x8513;
    const W_HI: u16 = 0x0005;

    #[test]
    fn mixed_c_backward_and_forward() {
        // 0x100: c, 0x102: w, 0x106: c, 0x108: w (pc), 0x10c: c
        let parcels = [C, W_LO, W_HI, C, W_LO, W_HI, C];
        let fetch = mem(0x100, &parcels);
        let ar = around(fetch, 0x108, true, 8, 8);
        assert_eq!(ar.pc_index, 3);
        assert_eq!(
            dump(&ar),
            vec![
                (0x100, &instr(&[C]), false),
                (0x102, &instr(&[W_LO, W_HI]), false),
                (0x106, &instr(&[C]), false),
                (0x108, &instr(&[W_LO, W_HI]), false),
                (0x10c, &instr(&[C]), false),
            ]
        );
        assert!(!ar.more_before);
        assert!(!ar.more_after);
    }

    #[test]
    fn limits_set_more_flags() {
        let parcels = [C; 10];
        let ar = around(mem(0x100, &parcels), 0x10a, true, 2, 2);
        let addrs: Vec<u64> = ar.lines.iter().map(|l| l.addr).collect();
        assert_eq!(addrs, vec![0x106, 0x108, 0x10a, 0x10c, 0x10e]);
        assert!(ar.more_before);
        assert!(ar.more_after);
    }

    #[test]
    fn window_starting_mid_instruction_resyncs() {
        let mut parcels = Vec::new();
        for _ in 0..5 {
            parcels.extend_from_slice(&[W_LO, W_HI]);
        }
        parcels.push(C);
        for _ in 0..5 {
            parcels.extend_from_slice(&[W_LO, W_HI]);
        }
        let pc = 0x100 + 2 * u64::fit_from(parcels.len());
        parcels.push(C);
        let ar = around(mem(0x100, &parcels), pc, true, 1, 0);
        assert_eq!(
            dump(&ar),
            vec![
                (pc - 4, &instr(&[W_LO, W_HI]), false),
                (pc, &instr(&[C]), false)
            ]
        );
        assert!(ar.more_before);
    }

    #[test]
    fn not_executable_right_before_pc() {
        let ar = around(mem(0x100, &[C, C]), 0x100, true, 4, 4);
        assert_eq!(ar.pc_index, 0);
        assert_eq!(ar.lines.len(), 2);
        assert!(!ar.more_before);
    }

    #[test]
    fn not_executable_at_pc() {
        let ar = around(mem(0x100, &[C, C]), 0x104, true, 4, 4);
        assert_eq!(
            dump(&ar),
            vec![
                (0x100, &instr(&[C]), false),
                (0x102, &instr(&[C]), false),
                (0x104, &LineKind::NotExecutable, false),
            ]
        );
        assert!(!ar.more_after);
    }

    #[test]
    fn truncated_after_pc() {
        let ar = around(mem(0x100, &[C, W_LO]), 0x100, true, 4, 4);
        assert_eq!(
            dump(&ar),
            vec![
                (0x100, &instr(&[C]), false),
                (0x102, &LineKind::Truncated(vec![W_LO]), false),
            ]
        );
    }

    #[test]
    fn no_c_steps_back_by_4() {
        // without the c extension `C` is just the low half of an unknown 32-bit instruction
        let parcels = [W_LO, W_HI, C, C, W_LO, W_HI];
        let ar = around(mem(0x100, &parcels), 0x108, false, 4, 4);
        assert_eq!(
            dump(&ar),
            vec![
                (0x100, &instr(&[W_LO, W_HI]), false),
                (0x104, &instr(&[C, C]), false),
                (0x108, &instr(&[W_LO, W_HI]), false),
            ]
        );
    }

    #[test]
    fn no_c_misaligned() {
        let ar = around(mem(0x100, &[C; 8]), 0x102, false, 4, 4);
        assert_eq!(dump(&ar), vec![(0x102, &LineKind::Misaligned, false)]);
    }

    #[test]
    fn disagreement_marks_uncertain() {
        let parcels = [C, W_LO, W_LO, W_LO, C, C];
        let ar = around(mem(0x100, &parcels), 0x10a, true, 8, 0);
        assert_eq!(
            dump(&ar),
            vec![
                (0x100, &instr(&[C]), false),
                (0x102, &instr(&[W_LO, W_LO]), false),
                (0x106, &instr(&[W_LO, C]), true),
                (0x10a, &instr(&[C]), false),
            ]
        );
    }

    #[test]
    fn no_starts_that_hit_pc() {
        let ar = around(mem(0x100, &[W_LO, C]), 0x102, true, 4, 0);
        assert_eq!(ar.pc_index, 0);
        assert!(ar.more_before);
    }
}
