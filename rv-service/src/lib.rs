#[cfg(windows)]
pub mod win;

pub const SERVICE: &str = "ryNetCore";
pub const PIPE: &str = r"\\.\pipe\ryNet.Core";
pub const TASK: &str = r"\ryNet\Core";
pub const CORE: &str = "rynet-core.exe";
pub const DLL: &str = "wintun.dll";
pub const BYE: &str = "{\"cmd\":\"bye\"}\n";
pub const PIPE_ACCESS: u32 = 0x12_019b;
pub const SERVICE_ACCESS: u32 = 0x14;
pub const HELLO_MAX: usize = 128;
const CLIENTS_MAX: usize = 32;

pub fn pipe_sddl() -> String {
    format!("D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;{PIPE_ACCESS:#x};;;IU)")
}

pub fn service_sddl() -> String {
    format!("D:P(A;;0xf01ff;;;SY)(A;;0xf01ff;;;BA)(A;;{SERVICE_ACCESS:#x};;;IU)")
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hello {
    pub english: bool,
    pub debug: bool,
    pub portable: bool,
}

impl Hello {
    pub fn line(self) -> String {
        let Hello { english, debug, portable } = self;
        format!("ryNet 1 lang={} debug={} portable={}\n", if english { "en" } else { "ru" }, debug as u8, portable as u8)
    }

    pub fn parse(line: &[u8]) -> Option<Hello> {
        let line = std::str::from_utf8(line).ok()?;
        let mut words = line.strip_suffix('\n').unwrap_or(line).split(' ');
        if (words.next(), words.next()) != (Some("ryNet"), Some("1")) {
            return None;
        }
        let (mut english, mut debug, mut portable) = (None, None, None);
        for word in words {
            let (slot, on) = match word {
                "lang=en" => (&mut english, true),
                "lang=ru" => (&mut english, false),
                "debug=1" => (&mut debug, true),
                "debug=0" => (&mut debug, false),
                "portable=1" => (&mut portable, true),
                "portable=0" => (&mut portable, false),
                _ => return None,
            };
            if slot.replace(on).is_some() {
                return None;
            }
        }
        Some(Hello { english: english?, debug: debug?, portable: portable? })
    }

    pub fn env(self, client: &str) -> Vec<(&'static str, String)> {
        let mut env = vec![("RYNET_LANG", if self.english { "en" } else { "ru" }.to_string())];
        if self.debug {
            env.push(("RUST_LOG", "info,rv=debug".into()));
        }
        if self.portable
            && let Some((dir, _)) = client.rsplit_once('\\')
        {
            env.push(("RYNET_HOME", format!(r"{dir}\data")));
        }
        env
    }
}

pub fn env_block(base: &[u16], set: &[(&str, String)]) -> Vec<u16> {
    let name = |v: &[u16]| {
        let end = v.iter().skip(1).position(|&c| c == b'=' as u16).map_or(v.len(), |n| n + 1);
        String::from_utf16_lossy(&v[..end]).to_uppercase()
    };
    let ours = |n: &str| n.starts_with("RYNET_") || n == "RUST_LOG";
    let mut all: Vec<(String, Vec<u16>)> =
        base.split(|&c| c == 0).take_while(|v| !v.is_empty()).map(|v| (name(v), v.to_vec())).filter(|(n, _)| !ours(n)).collect();
    all.extend(set.iter().map(|(n, v)| (n.to_uppercase(), format!("{n}={v}").encode_utf16().collect())));
    all.sort_by(|a, b| a.0.cmp(&b.0));
    let mut block: Vec<u16> = all.into_iter().flat_map(|(_, v)| v.into_iter().chain([0])).collect();
    block.push(0);
    block
}

pub fn same_path(a: &str, b: &str) -> bool {
    let plain = |p: &str| p.trim().trim_start_matches(r"\\?\").replace('/', "\\").to_lowercase();
    !a.trim().is_empty() && plain(a) == plain(b)
}

pub fn merge(have: Vec<String>, new: &str) -> Vec<String> {
    let mut all: Vec<String> = have.into_iter().filter(|c| !same_path(c, new)).collect();
    all.push(new.trim().into());
    all.split_off(all.len().saturating_sub(CLIENTS_MAX))
}

pub fn quote(arg: &str) -> String {
    let tail = arg.len() - arg.trim_end_matches('\\').len();
    format!("\"{arg}{}\"", "\\".repeat(tail))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Way {
    Service,
    Adopt,
    Ask,
}

pub fn way(service: bool, task: impl FnOnce() -> bool, same_files: impl FnOnce() -> bool) -> Way {
    let way = if service {
        Way::Service
    } else if task() {
        Way::Adopt
    } else {
        return Way::Ask;
    };
    if same_files() { way } else { Way::Ask }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step {
    Rights = 1,
    Copy,
    Changed,
    Stop,
    Replace,
    Service,
    Remove,
}

impl Step {
    const ALL: [Step; 7] = [Step::Rights, Step::Copy, Step::Changed, Step::Stop, Step::Replace, Step::Service, Step::Remove];

    pub fn code(self, os: i32) -> i32 {
        (self as i32) << 16 | os & 0xffff
    }

    pub fn of(code: i32) -> Option<(Step, i32)> {
        Step::ALL.into_iter().find(|s| *s as i32 == code >> 16).map(|s| (s, code & 0xffff))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn hello_survives_the_pipe() {
        for bits in 0..8 {
            let h = Hello { english: bits & 1 != 0, debug: bits & 2 != 0, portable: bits & 4 != 0 };
            assert!(h.line().len() < HELLO_MAX);
            assert_eq!(Hello::parse(h.line().as_bytes()), Some(h));
        }
    }

    #[test]
    fn hello_takes_only_known_words() {
        for bad in [
            "",
            "ryNet",
            "ryNet 1",
            "ryNet 2 lang=en debug=0 portable=0",
            "ryNet 1 lang=en debug=0",
            "ryNet 1 lang=en debug=0 portable=0 PATH=C:\\x",
            "ryNet 1 lang=en debug=0 portable=C:\\x",
            "ryNet 1 lang=en lang=ru debug=0 portable=0",
            "ryNet 1 lang=en  debug=0 portable=0",
            "ryNet 1 lang=en debug=0 portable=0\r",
            "ryNet 1 lang=en debug=0 portable=0\nx",
            "GET / HTTP/1.1",
        ] {
            assert_eq!(Hello::parse(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(Hello::parse(b"ryNet 1 lang=en debug=0 portable=\xff"), None);
        assert!(Hello::parse(b"ryNet 1 portable=0 lang=ru debug=1\n").is_some());
    }

    #[test]
    fn environment_comes_from_the_checked_client() {
        let h = Hello { english: true, debug: true, portable: true };
        assert_eq!(
            h.env(r"D:\Apps\ryNet\rynet.exe"),
            [("RYNET_LANG", "en".into()), ("RUST_LOG", "info,rv=debug".to_string()), ("RYNET_HOME", r"D:\Apps\ryNet\data".into())]
        );
        let h = Hello { english: false, debug: false, portable: false };
        assert_eq!(h.env(r"D:\Apps\ryNet\rynet.exe"), [("RYNET_LANG", "ru".to_string())]);
    }

    #[test]
    fn environment_block_replaces_our_names_and_stays_sorted() {
        let base =
            wide("=C:=C:\\x\0windir=C:\\Windows\0APPDATA=C:\\я\0rynet_home=C:\\evil\0Rust_Log=trace\0RYNET_CORE=C:\\evil.exe\0\0junk");
        let block = env_block(&base, &[("RYNET_LANG", "en".into()), ("RYNET_HOME", "D:\\data".into())]);
        assert_eq!(block, wide("=C:=C:\\x\0APPDATA=C:\\я\0RYNET_HOME=D:\\data\0RYNET_LANG=en\0windir=C:\\Windows\0\0"));
        assert_eq!(env_block(&[0, 0], &[("A", "1".into())]), wide("A=1\0\0"));
    }

    #[test]
    fn paths_are_compared_as_windows_does() {
        assert!(same_path(r"C:\Program Files\ryNet\RYNET.exe", r"c:\program files\rynet\rynet.exe"));
        assert!(same_path(r"\\?\C:\Папка\rynet.exe", "C:/ПАПКА/rynet.exe\r\n"));
        assert!(!same_path(r"C:\a\rynet.exe", r"C:\b\rynet.exe"));
        assert!(!same_path("", ""));
        assert!(!same_path(" ", "\n"));
    }

    #[test]
    fn clients_keep_both_users() {
        let a = merge(vec![], r"C:\Users\a\rynet.exe");
        let b = merge(a, r"C:\Users\b\rynet.exe");
        assert_eq!(b, [r"C:\Users\a\rynet.exe", r"C:\Users\b\rynet.exe"]);
        assert_eq!(merge(b, r"c:\users\A\rynet.exe"), [r"C:\Users\b\rynet.exe", r"c:\users\A\rynet.exe"]);
        let many = (0..40).fold(vec![], |all, n| merge(all, &format!(r"C:\{n}.exe")));
        assert_eq!((many.len(), many[31].as_str()), (32, r"C:\39.exe"));
    }

    #[test]
    fn arguments_with_spaces_stay_whole() {
        assert_eq!(quote(r"C:\Program Files\ryNet\rynet.exe"), "\"C:\\Program Files\\ryNet\\rynet.exe\"");
        assert_eq!(quote(r"C:\a b\"), "\"C:\\a b\\\\\"");
    }

    #[test]
    fn users_get_no_more_than_they_need() {
        const CREATE_PIPE_INSTANCE: u32 = 4;
        const WRITE_DAC: u32 = 0x4_0000;
        assert_eq!(PIPE_ACCESS & (CREATE_PIPE_INSTANCE | WRITE_DAC), 0);
        assert_eq!(SERVICE_ACCESS, 0x10 | 0x4);
        assert_eq!(pipe_sddl(), "D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;0x12019b;;;IU)");
        assert_eq!(service_sddl(), "D:P(A;;0xf01ff;;;SY)(A;;0xf01ff;;;BA)(A;;0x14;;;IU)");
    }

    #[test]
    fn the_old_task_is_used_once_and_only_with_the_same_core() {
        let never = || -> bool { panic!("not asked for") };
        assert_eq!(way(true, never, || true), Way::Service);
        assert_eq!(way(true, never, || false), Way::Ask);
        assert_eq!(way(false, || true, || true), Way::Adopt);
        assert_eq!(way(false, || true, || false), Way::Ask);
        assert_eq!(way(false, || false, never), Way::Ask);
    }

    #[test]
    fn install_errors_fit_an_exit_code() {
        for step in Step::ALL {
            assert_eq!(Step::of(step.code(1223)), Some((step, 1223)));
        }
        assert_eq!(Step::of(Step::Stop.code(-2147024891)), Some((Step::Stop, 5)));
        for other in [0, 1, 1223, -1, -1073741819] {
            assert_eq!(Step::of(other), None, "{other}");
        }
    }
}
