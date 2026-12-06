//! Test-only same-runner node screen: no production diagnostics or tuning.
use super::*;
fn ticks(children: &[Child]) -> u64 {
    children[..4].iter().map(|child| {
        let text = fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
        let fields: Vec<_> = text.rsplit_once(") ").unwrap().1.split_whitespace().collect();
        fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
    }).sum()
}
fn cpu_probe(before: u64, after: u64, hz: f64) -> f64 { (after - before) as f64 / hz }
pub(super) fn run(names: &[String], children: &[Child], deploy: &Path) {
    let output = PathBuf::from(std::env::var("BOREAS_NODE_SCREEN").unwrap());
    fs::create_dir_all(&output).unwrap();
    // SAFETY: sysconf takes a constant selector, no pointers.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    assert!(hz > 0.0);
    let start = ticks(children);
    thread::sleep(Duration::from_secs(2));
    eprintln!("NODE_SCREEN idle_cpu_seconds={:.6} wall_seconds=2", cpu_probe(start,ticks(children),hz));
    for profile in ["low-rtt", "rtt68ms"] {
        if profile == "rtt68ms" {
            for name in names {
                ip(&["netns","exec",name,"tc","qdisc","replace","dev","eth0","root","netem","delay","34ms"]);
            }
        }
        for reverse in [false, true] {
            let server = Command::new("ip").args(["netns","exec",&names[0],"iperf3","-s","-1","-p","7521","-B","10.20.1.1","-J"])
                .stdout(Stdio::from(fs::File::create(output.join(format!("{profile}-{reverse}-server.json"))).unwrap()))
                .stderr(Stdio::null()).spawn().unwrap();
            thread::sleep(Duration::from_millis(100));
            let cpu = ticks(children);
            let mut command = Command::new("ip");
            command.args(["netns","exec",&names[3],"iperf3","-c","10.20.1.1","-p","7521","-t","4","-i","1","-P","1","-J"]);
            if reverse { command.arg("-R"); }
            let result = command.output().unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
            let end = ticks(children);
            let mut server = server;
            assert!(server.wait().unwrap().success());
            fs::write(output.join(format!("{profile}-{reverse}-client.json")), &result.stdout).unwrap();
            eprintln!("NODE_SCREEN profile={profile} reverse={reverse} endpoint_cpu_seconds={:.6}",cpu_probe(cpu,end,hz));
        }
    }
    for (index, _) in children[..4].iter().enumerate() {
        fs::copy(deploy.join(format!("process-{index}/node.log")),output.join(format!("node-{index}.log"))).unwrap();
    }
}
