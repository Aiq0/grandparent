use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::process::exit;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = concat!(
    "\
Usage: grandparent [OPTIONS] PROGRAM [ARGS]...

  Run program with grandparent version ",
    env!("CARGO_PKG_VERSION"),
    ".

Options:
  -m, --memory INTEGER            Maximum data segment size in kilobytes.
  -t, --cpu-time INTEGER          Maximum CPU time in milliseconds.
  -r, --real-time INTEGER         Maximum real-time execution time in milliseconds.
      --stack INTEGER             Stack size limit in kilobytes (-1 for unlimited).
  -f, --file-size INTEGER         Maximum file size in kilobytes.
  -p, --processes INTEGER         Maximum number of threads or processes.
      --stdin FILE                Redirect a file to the program's stdin.
      --stdout FILE               Redirect the program's stdout to a file.
      --stderr FILE               Redirect the program's stderr to a file.
      --stderr-to-stdout          Redirect the program's stderr to stdout.
  -s, --stats FILE                Save execution statistics (use '-' for stdout).
      --fs-readonly PATH          Allow read from files/folders under PATH.
      --fs-writeonly PATH         Allow write to files/folders under PATH.
      --fs-readwrite PATH         Allow read/write under PATH.
      --env NAME VALUE            Set an environment variable.
      --empty-env                 Do not inherit grandparent's environment.
      --setuid UID                Run the program with this UID.
      --setgid GID                Run the program with this GID.
      --dangerously-allow-root    Permit a child with UID 0 or GID 0.
      --drop-caps                 Drop the program's capabilities.
      --seccomp-default POLICY    Default syscall policy: allow, deny, kill, none.
      --seccomp-allow SYSCALL     Allow syscall.
      --seccomp-deny SYSCALL      Deny syscall (return EPERM).
      --seccomp-kill SYSCALL      Kill process on that syscall.
  -h, --help                      Show this message and exit.
  -V, --version                   Show version and exit.",
);

#[derive(Clone, Copy)]
pub(crate) enum FsMode {
    Ro,
    Wo,
    Rw,
}

#[derive(Clone, Copy)]
pub(crate) enum StackLimit {
    Unlimited,
    Bytes(u64),
}

#[derive(Default)]
pub(crate) struct Config {
    pub(crate) memory: Option<u64>, // bytes
    pub(crate) cpu_time_ms: Option<u64>,
    pub(crate) real_time_ms: Option<u64>,
    pub(crate) stack: Option<StackLimit>,
    pub(crate) file_size: Option<u64>, // bytes
    pub(crate) processes: Option<u64>,
    pub(crate) io: [Option<OsString>; 3],
    pub(crate) stderr_to_stdout: bool,
    pub(crate) stats: Option<OsString>,
    pub(crate) fs: Vec<(FsMode, OsString)>,
    pub(crate) env: Vec<(OsString, OsString)>,
    pub(crate) empty_env: bool,
    pub(crate) setuid: Option<u32>,
    pub(crate) setgid: Option<u32>,
    pub(crate) allow_root: bool,
    pub(crate) drop_caps: bool,
    pub(crate) seccomp_default: Option<String>,
    pub(crate) seccomp_allow: Vec<syscalls::Sysno>,
    pub(crate) seccomp_deny: Vec<syscalls::Sysno>,
    pub(crate) seccomp_kill: Vec<syscalls::Sysno>,
    pub(crate) program: OsString,
    pub(crate) args: Vec<OsString>,
}

pub(crate) fn usage_error(msg: &str) -> ! {
    eprintln!("Usage: grandparent [OPTIONS] PROGRAM [ARGS]...\nTry 'grandparent --help' for help.\n\nError: {msg}");

    exit(2)
}

fn flag(name: &str, inline: Option<OsString>) -> bool {
    if inline.is_some() {
        usage_error(&format!("Option '--{name}' does not take a value."));
    }

    true
}

fn integer(raw: OsString, opt: &str) -> i64 {
    raw.to_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| usage_error(&format!("Option '{opt}' requires an integer.")))
}

fn positive(raw: OsString, opt: &str) -> u64 {
    match integer(raw, opt) {
        v if v > 0 => v as u64,
        _ => usage_error(&format!("Option '{opt}' requires a positive integer.")),
    }
}

fn kilobytes(raw: OsString, opt: &str) -> u64 {
    positive(raw, opt).checked_mul(1000).unwrap_or_else(|| usage_error(&format!("Option '{opt}' value is too large.")))
}

fn id(raw: OsString, opt: &str) -> u32 {
    match raw.to_str().and_then(|s| s.parse::<u32>().ok()) {
        Some(value) if value != u32::MAX => value,
        _ => usage_error(&format!("Option '{opt}' requires an integer between 0 and {}.", u32::MAX - 1)),
    }
}

fn stack_limit(raw: OsString, opt: &str) -> StackLimit {
    match integer(raw, opt) {
        -1 => StackLimit::Unlimited,
        v if v > 0 => StackLimit::Bytes(
            (v as u64).checked_mul(1000).unwrap_or_else(|| usage_error(&format!("Option '{opt}' value is too large."))),
        ),
        _ => usage_error(&format!("Option '{opt}' requires a positive integer or -1.")),
    }
}

fn string(raw: OsString, opt: &str) -> String {
    raw.into_string().unwrap_or_else(|_| usage_error(&format!("Option '{opt}' requires valid UTF-8.")))
}

fn syscall(raw: OsString, opt: &str) -> syscalls::Sysno {
    let name = string(raw, opt);
    name.parse().unwrap_or_else(|_| usage_error(&format!("Unknown syscall '{name}' for '{opt}'.")))
}

pub(crate) fn parse_args() -> Config {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    let mut cfg = Config::default();
    let mut i = 0;

    while i < args.len() {
        let b = args[i].as_bytes();
        if b == b"--" {
            i += 1;
            break;
        }

        if b == b"-" || !b.starts_with(b"-") {
            break;
        }

        let s = args[i].to_str().unwrap_or_else(|| usage_error("Invalid UTF-8 in option."));

        let (name, inline) = if let Some(rest) = s.strip_prefix("--") {
            rest.split_once('=').map_or((rest, None), |(n, v)| (n, Some(OsString::from(v))))
        } else {
            let long = match b[1] {
                b'm' => "memory",
                b't' => "cpu-time",
                b'r' => "real-time",
                b'f' => "file-size",
                b'p' => "processes",
                b's' => "stats",
                b'h' => "help",
                b'V' => "version",
                c => usage_error(&format!("No such option: -{}", c as char)),
            };
            (long, (s.len() > 2).then(|| OsString::from(&s[2..])))
        };

        i += 1;
        let opt = format!("--{name}");

        let mut get = |v: Option<OsString>| {
            if let Some(v) = v {
                return v;
            }
            if i >= args.len() {
                usage_error(&format!("Option '{opt}' requires an argument."));
            }
            i += 1;

            args[i - 1].clone()
        };

        match name {
            "memory" => cfg.memory = Some(kilobytes(get(inline), &opt)),
            "cpu-time" => cfg.cpu_time_ms = Some(positive(get(inline), &opt)),
            "real-time" => cfg.real_time_ms = Some(positive(get(inline), &opt)),
            "stack" => cfg.stack = Some(stack_limit(get(inline), &opt)),
            "file-size" => cfg.file_size = Some(kilobytes(get(inline), &opt)),
            "processes" => cfg.processes = Some(positive(get(inline), &opt)),
            "stdin" => cfg.io[0] = Some(get(inline)),
            "stdout" => cfg.io[1] = Some(get(inline)),
            "stderr" => cfg.io[2] = Some(get(inline)),
            "stats" => cfg.stats = Some(get(inline)),
            "fs-readonly" => cfg.fs.push((FsMode::Ro, get(inline))),
            "fs-writeonly" => cfg.fs.push((FsMode::Wo, get(inline))),
            "fs-readwrite" => cfg.fs.push((FsMode::Rw, get(inline))),
            "env" => cfg.env.push((get(inline), get(None))),
            "setuid" => cfg.setuid = Some(id(get(inline), &opt)),
            "setgid" => cfg.setgid = Some(id(get(inline), &opt)),
            "dangerously-allow-root" => cfg.allow_root = flag(name, inline),
            "seccomp-default" => {
                let v = string(get(inline), &opt).to_ascii_lowercase();
                if !matches!(v.as_str(), "allow" | "deny" | "kill" | "none") {
                    usage_error("Invalid value for '--seccomp-default'.");
                }
                cfg.seccomp_default = Some(v);
            }
            "seccomp-allow" => cfg.seccomp_allow.push(syscall(get(inline), &opt)),
            "seccomp-deny" => cfg.seccomp_deny.push(syscall(get(inline), &opt)),
            "seccomp-kill" => cfg.seccomp_kill.push(syscall(get(inline), &opt)),
            "stderr-to-stdout" => cfg.stderr_to_stdout = flag(name, inline),
            "empty-env" => cfg.empty_env = flag(name, inline),
            "drop-caps" => cfg.drop_caps = flag(name, inline),
            "help" => {
                flag(name, inline);
                println!("{HELP}");
                exit(0);
            }
            "version" => {
                flag(name, inline);
                println!("grandparent {VERSION}");
                exit(0);
            }
            _ => usage_error(&format!("No such option: {opt}")),
        }
    }

    if i >= args.len() {
        usage_error("Missing argument 'PROGRAM'.");
    }

    if cfg.setuid.is_some() != cfg.setgid.is_some() {
        usage_error("Options '--setuid' and '--setgid' must be used together.");
    }

    cfg.program = args[i].clone();
    cfg.args = args[i + 1..].to_vec();

    cfg
}
