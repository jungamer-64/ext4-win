//! GNU option scanning shared by the file commands. Options and operands may be mixed until
//! `--`. The command assigns meaning and decides which options consume a value.
use alloc::vec::IntoIter;

/// Scanner over one complete argument vector.
#[derive(Debug)]
pub struct Options {
    /// Arguments not yet classified.
    args: IntoIter<String>,
    /// Accepted single-letter options.
    short: &'static str,
    /// Long spellings and the option they select. Targets outside `short` are long-only.
    long: &'static [(&'static str, char)],
    /// Letters remaining in the current `-abc` cluster, which may also be an attached value.
    cluster: String,
    /// Value attached to a long option with `=`.
    inline: Option<String>,
    /// Current option as written, for diagnostics.
    current: String,
    /// Arguments that are not options.
    operands: Vec<String>,
}

impl Options {
    /// Binds the accepted spellings before reading any argument.
    pub fn new(
        args: Vec<String>,
        short: &'static str,
        long: &'static [(&'static str, char)],
    ) -> Self {
        Self {
            args: args.into_iter(),
            short,
            long,
            cluster: String::new(),
            inline: None,
            current: String::new(),
            operands: Vec::new(),
        }
    }

    /// Selects the next option, collecting operands on the way.
    /// # Errors
    /// Rejects unknown options and a value attached to an option that did not consume it.
    pub fn next_flag(&mut self) -> Result<Option<char>, String> {
        if self.inline.is_some() {
            return Err(format!("unexpected value for {}", self.current));
        }
        loop {
            let mut letters = self.cluster.chars();
            if let Some(letter) = letters.next() {
                self.cluster = letters.as_str().to_owned();
                self.current = format!("-{letter}");
                if self.short.contains(letter) {
                    return Ok(Some(letter));
                }
                return Err(format!("unknown option {}", self.current));
            }
            let Some(arg) = self.args.next() else {
                return Ok(None);
            };
            if arg == "--" {
                self.operands.extend(self.args.by_ref());
                return Ok(None);
            }
            if let Some(option) = arg.strip_prefix("--") {
                let (name, value) = option
                    .split_once('=')
                    .map_or((option, None), |(name, value)| {
                        (name, Some(value.to_owned()))
                    });
                self.current = format!("--{name}");
                self.inline = value;
                return self
                    .long
                    .iter()
                    .find(|(spelling, _)| *spelling == name)
                    .map(|(_, letter)| Some(*letter))
                    .ok_or_else(|| format!("unknown option --{name}"));
            }
            match arg.strip_prefix('-').filter(|letters| !letters.is_empty()) {
                Some(letters) => self.cluster = letters.to_owned(),
                None => self.operands.push(arg),
            }
        }
    }

    /// Consumes the current option's value, attached or in the following argument.
    /// # Errors
    /// Reports an option at the end of the command line.
    pub fn value(&mut self) -> Result<String, String> {
        if let Some(value) = self.inline.take() {
            return Ok(value);
        }
        if !self.cluster.is_empty() {
            return Ok(core::mem::take(&mut self.cluster));
        }
        self.args
            .next()
            .ok_or_else(|| format!("missing value for {}", self.current))
    }

    /// Returns the operands after the scan reached its end.
    pub fn into_operands(self) -> Vec<String> {
        self.operands
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Errors
    /// Reports an unexpected rejection of the accepted command line.
    /// # Panics
    /// Attached, separate and inline values must select the same option.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "each scan result is asserted separately from argument rejection"
    )]
    fn mixed_spellings_and_operands() -> Result<(), String> {
        let scan = |args: &[&str]| {
            let args = args.iter().map(|arg| (*arg).to_owned()).collect();
            let mut options = Options::new(args, "Rn", &[("name", 'n'), ("test", 'T')]);
            let mut seen = Vec::new();
            while let Some(flag) = options.next_flag()? {
                let value = if flag == 'n' {
                    Some(options.value()?)
                } else {
                    None
                };
                seen.push((flag, value));
            }
            Ok::<_, String>((seen, options.into_operands()))
        };
        let named = |value: &str| ('n', Some(value.to_owned()));
        let (seen, operands) =
            scan(&["a", "-Rnx", "-n", "-y", "--name=z=1", "--test", "--", "-R"])?;
        assert_eq!(
            seen,
            [
                ('R', None),
                named("x"),
                named("-y"),
                named("z=1"),
                ('T', None)
            ]
        );
        assert_eq!(operands, ["a", "-R"]);
        assert_eq!(scan(&["-"])?.1, ["-"]);
        for rejected in [["-T"], ["--test=1"], ["-n"], ["--other"]] {
            assert!(scan(&rejected).is_err());
        }
        Ok(())
    }
}
