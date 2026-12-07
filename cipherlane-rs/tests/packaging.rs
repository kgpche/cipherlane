//! deb 里随包分发的 shell 脚本的行为测试（v1.0.2 起；仅 Linux——deb 只发 Linux）。
//!
//! 覆盖桌面启动器 `/usr/lib/cipherlane/cipherlane-app`。它由 build/package.sh 以 heredoc
//! 生成，这里把那段正文原样抽出来交给 /bin/sh 真跑：启动器用到的外部命令全部换成 PATH
//! 上的替身（curl / pgrep / cipherlane-tray / xdg-open），PATH 里除此之外只有它在"服务
//! 在跑"路径上用到的三个真命令（sed / nohup / mkdir）。所以不碰真实的服务器、托盘和
//! 浏览器，不占端口，可以和其他套件并行。
//! "服务没在跑 → 后台启动 /usr/bin/cipherlane"那条分支在这里走不到：替身 curl 恒报
//! "服务在跑"。
//!
//! 背景：托盘只在登录时自启动一次。手动「退出托盘」或它异常结束之后，桌面上没有任何
//! 入口能把它找回来（应用列表里没有托盘项，升级安装包也不会重启它），图标会一直缺席到
//! 下次登录——v1.0.2 起由启动器补上这一步，这组测试锁住这个行为。
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::{unique_dir, wait_until};

/// 启动器经 CIPHERLANE_PORT 拿到的端口（只用来拼 URL 和传给托盘，不会真的去监听）
const PORT: &str = "47999";
/// 替身 curl 报告的局域网地址：启动器打开主页用的就是它
const LAN: &str = "192.168.50.7";
/// 替身托盘等测试放行的最长时间（× 0.1s）：测试中途 panic 也不会留下常驻进程
const TRAY_SELF_EXIT_TICKS: usize = 300;

// ---------- 取出被测脚本 ----------

/// build/package.sh 里桌面启动器 heredoc 的正文（`<< 'APP'` 到单独一行的 `APP` 之间）。
fn launcher_source() -> String {
    let package_sh = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cipherlane-rs 应位于仓库根目录下")
        .join("build/package.sh");
    let text =
        fs::read_to_string(&package_sh).unwrap_or_else(|e| panic!("读取 {} 失败: {e}", package_sh.display()));
    let marker = "cipherlane-app\" << 'APP'";
    let start = text
        .lines()
        .position(|line| line.ends_with(marker))
        .unwrap_or_else(|| {
            panic!("{} 里找不到桌面启动器的 heredoc（应以 {marker} 结尾）", package_sh.display())
        });
    let mut body = String::new();
    for line in text.lines().skip(start + 1) {
        if line == "APP" {
            return body;
        }
        body.push_str(line);
        body.push('\n');
    }
    panic!("{} 里桌面启动器的 heredoc 没有结束标记（单独一行的 APP）", package_sh.display());
}

// ---------- 替身 ----------

#[derive(Clone, Copy)]
enum Pgrep {
    /// PATH 上没有 pgrep
    Missing,
    /// pgrep 报"有托盘在跑"
    SeesTray,
    /// pgrep 报"没有托盘"
    SeesNone,
}

#[derive(Clone, Copy)]
enum TrayBin {
    /// PATH 上没有 cipherlane-tray
    Missing,
    Present,
}

/// 跑一次启动器所需的替身与记录文件（各用例各一份，互不相干；用完自动删除）。
struct Fix {
    dir: PathBuf,
    /// 交给启动器的 PATH：只有替身和 sed / nohup / mkdir
    bin: PathBuf,
    /// 替身 xdg-open 记下的 URL
    opened: PathBuf,
    /// 替身托盘记下的自己的 PID
    tray_pid: PathBuf,
    /// 替身托盘记下的 PORT
    tray_env: PathBuf,
    /// 出现即放行替身托盘退出
    tray_stop: PathBuf,
    /// 启动器给后台进程写的日志（$XDG_STATE_HOME/cipherlane/app.log）
    app_log: PathBuf,
}

/// 用完即清（含断言失败提前退出的路径）。此时替身托盘若还在跑，脚本文件已 unlink
/// 不影响它继续执行，到时间照样自行退出。
impl Drop for Fix {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// 在当前 PATH 里找一个真命令的绝对路径（给替身用，让替身不依赖被改写后的 PATH）。
fn real_path(tool: &str) -> PathBuf {
    let path = std::env::var_os("PATH").expect("PATH");
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(tool);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("当前 PATH 里找不到 {tool}");
}

/// 写一个可执行的 /bin/sh 替身脚本。
fn shim(path: &Path, body: String) {
    fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// 路径嵌进 shell 脚本时的单引号写法。
fn q(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

fn fix(pgrep: Pgrep, tray: TrayBin) -> Fix {
    let dir = unique_dir("cipherlane-launcher");
    let bin = dir.join("bin");
    let state = dir.join("state");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&state).unwrap();

    // "服务在跑"这条路径上用到的真命令只有这三个（其余是内建或替身）
    for tool in ["sed", "nohup", "mkdir"] {
        symlink(real_path(tool), bin.join(tool)).unwrap();
    }
    shim(
        &bin.join("curl"),
        format!(
            "# 替身 curl：启动器靠它探测 /api/version 并取 lan；恒报\"服务在跑\"\n\
             echo '{{\"lan\":\"{LAN}\",\"rooms\":0,\"version\":\"test\"}}'\n"
        ),
    );
    let pgrep_body = match pgrep {
        Pgrep::Missing => None,
        Pgrep::SeesTray => Some("# 替身 pgrep：有托盘在跑\nexit 0\n".to_string()),
        Pgrep::SeesNone => Some("# 替身 pgrep：没有托盘\nexit 1\n".to_string()),
    };
    if let Some(body) = pgrep_body {
        shim(&bin.join("pgrep"), body);
    }
    let opened = dir.join("opened-url");
    shim(
        &bin.join("xdg-open"),
        format!("# 替身 xdg-open：只记下要打开的 URL\nprintf '%s\\n' \"$1\" > {}\n", q(&opened)),
    );

    let tray_pid = dir.join("tray-pid");
    let tray_env = dir.join("tray-env");
    let tray_stop = dir.join("tray-stop");
    if let TrayBin::Present = tray {
        shim(
            &bin.join("cipherlane-tray"),
            format!(
                "# 替身托盘：记下 PID 与启动器传进来的 PORT，然后等测试放行（超时自行退出）\n\
                 echo \"$$\" > {pid}\n\
                 echo \"PORT=${{PORT:-unset}}\" > {env}\n\
                 echo \"tray started\"\n\
                 i=0\n\
                 while [ ! -f {stop} ] && [ \"$i\" -lt {ticks} ]; do {sleep} 0.1; i=$((i + 1)); done\n",
                pid = q(&tray_pid),
                env = q(&tray_env),
                stop = q(&tray_stop),
                ticks = TRAY_SELF_EXIT_TICKS,
                sleep = q(&real_path("sleep")),
            ),
        );
    }
    Fix {
        dir,
        bin,
        opened,
        tray_pid,
        tray_env,
        tray_stop,
        app_log: state.join("cipherlane").join("app.log"),
    }
}

/// 真跑一次启动器。它以 `exec xdg-open` 结束，这里给 20s 上限：卡住时带着输出失败，
/// 而不是挂死整个套件。
fn run(f: &Fix) -> Output {
    let script = f.dir.join("cipherlane-app");
    fs::write(&script, launcher_source()).unwrap();
    let mut child = Command::new("/bin/sh")
        .arg(&script)
        // PATH 之外的环境照常继承，只覆盖会影响启动器行为的这几项
        .env("PATH", &f.bin)
        .env("HOME", f.dir.join("home")) // 不该被用到：XDG_STATE_HOME 优先
        .env("XDG_STATE_HOME", f.dir.join("state"))
        .env("CIPHERLANE_PORT", PORT)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 /bin/sh 失败");
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().expect("等待启动器失败").is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("启动器 20s 内没有退出（应以 exec xdg-open 结束）");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("读取启动器输出失败")
}

// ---------- 断言 ----------

/// 进程是否还活着（Linux：看 /proc/<pid>/stat 的状态位；已退出但没人回收的僵尸不算）。
fn proc_alive(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => match stat.rfind(')') {
            // 格式：pid (comm) 状态 ppid …
            Some(i) => stat[i + 2..].starts_with(|c: char| c != 'Z'),
            None => false,
        },
        Err(_) => false,
    }
}

fn assert_launcher_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what}: 启动器应以 xdg-open 的退出码正常结束，实际 {status}；stderr: {stderr}",
        status = out.status,
        stderr = String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_homepage_opened(f: &Fix, what: &str) {
    let url = wait_until(Duration::from_secs(5), || fs::read_to_string(&f.opened).ok())
        .unwrap_or_else(|| panic!("{what}: 启动器没有打开主页（替身 xdg-open 没被调用）"));
    assert_eq!(url.trim(), format!("http://{LAN}:{PORT}/"), "{what}: 打开的地址不对");
}

/// 启动器应已把托盘拉起来：带着同一个端口、输出进启动器日志、不随启动器退出而死。
/// 断言完放行替身并等它退出，不留常驻进程。
fn assert_tray_started(f: &Fix, what: &str) {
    let pid = wait_until(Duration::from_secs(5), || {
        fs::read_to_string(&f.tray_pid).ok().and_then(|s| s.trim().parse::<u32>().ok())
    })
    .unwrap_or_else(|| panic!("{what}: 托盘不在，启动器却没有把它拉起来"));
    let env = fs::read_to_string(&f.tray_env).unwrap();
    assert_eq!(env.trim(), format!("PORT={PORT}"), "{what}: 启动器应把自己的端口传给托盘");
    let log = fs::read_to_string(&f.app_log).unwrap_or_default();
    assert!(
        log.contains("tray started"),
        "{what}: 托盘的输出应写进启动器的日志 {}，实际读到: {log:?}",
        f.app_log.display()
    );
    assert!(proc_alive(pid), "{what}: 托盘应仍在运行（启动器退出不能带走它）");

    fs::write(&f.tray_stop, "").unwrap();
    wait_until(Duration::from_secs(5), || (!proc_alive(pid)).then_some(()));
}

/// 启动器已退出；它若误拉了托盘，替身会在几百毫秒内写下自己的 PID。
fn assert_tray_not_started(f: &Fix, what: &str) {
    std::thread::sleep(Duration::from_millis(400));
    assert!(!f.tray_pid.exists(), "{what}: 不该再拉托盘，启动器却又拉了一个");
}

/// 跳过就该静默跳过：没有东西可拉时，不能每次点开应用都往日志里写一行 nohup 的报错。
fn assert_app_log_quiet(f: &Fix, what: &str) {
    let log = fs::read_to_string(&f.app_log).unwrap_or_default();
    assert!(log.trim().is_empty(), "{what}: 跳过托盘这一步时不应往日志写东西，实际读到: {log:?}");
}

// ---------- 用例 ----------

#[test]
fn launcher_starts_tray_when_missing() {
    let f = fix(Pgrep::SeesNone, TrayBin::Present);
    let out = run(&f);
    assert_launcher_ok(&out, "托盘不在");
    assert_homepage_opened(&f, "托盘不在");
    assert_tray_started(&f, "托盘不在");
}

#[test]
fn launcher_does_not_start_a_second_tray() {
    let f = fix(Pgrep::SeesTray, TrayBin::Present);
    let out = run(&f);
    assert_launcher_ok(&out, "托盘已在跑");
    assert_homepage_opened(&f, "托盘已在跑");
    assert_tray_not_started(&f, "托盘已在跑");
}

#[test]
fn launcher_skips_tray_step_without_pgrep_or_tray_binary() {
    let cases = [
        ("系统里没有 pgrep", Pgrep::Missing, TrayBin::Present),
        ("包里没有托盘程序", Pgrep::SeesNone, TrayBin::Missing),
    ];
    for (what, pgrep, tray) in cases {
        let f = fix(pgrep, tray);
        let out = run(&f);
        assert_launcher_ok(&out, what);
        assert_homepage_opened(&f, what);
        // 没有 pgrep 时它同样报"没找到"——不能被当成"托盘不在"而盲拉一个
        assert_tray_not_started(&f, what);
        assert_app_log_quiet(&f, what);
    }
}

/// Linux getifaddrs() 依赖 NETLINK_ROUTE（AF_NETLINK）：systemd 单元若配置了
/// RestrictAddressFamilies 却漏掉 AF_NETLINK，开机后服务会永远枚举不到局域网网卡、
/// 只监听 127.0.0.1 且 /api/version 持续返回 lan:null。
#[test]
fn systemd_unit_allows_netlink_for_lan_discovery() {
    let package_sh = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cipherlane-rs 应位于仓库根目录下")
        .join("build/package.sh");
    let text =
        fs::read_to_string(&package_sh).unwrap_or_else(|e| panic!("读取 {} 失败: {e}", package_sh.display()));
    let marker = "cipherlane.service\" << 'UNIT'";
    let start = text
        .lines()
        .position(|line| line.ends_with(marker))
        .unwrap_or_else(|| panic!("{} 里找不到 systemd unit heredoc", package_sh.display()));
    let unit: Vec<&str> = text.lines().skip(start + 1).take_while(|&l| l != "UNIT").collect();
    let line = unit
        .iter()
        .find(|l| l.trim_start().starts_with("RestrictAddressFamilies="))
        .expect("cipherlane.service 应声明 RestrictAddressFamilies=");
    let families: Vec<&str> = line
        .split_once('=')
        .map(|(_, v)| v.split_whitespace().collect())
        .unwrap_or_default();
    assert!(
        families.contains(&"AF_NETLINK"),
        "cipherlane.service 的 RestrictAddressFamilies 必须包含 AF_NETLINK，否则开机后无法发现局域网网卡: {line}"
    );
}
