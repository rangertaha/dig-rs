//! Runs the test suite's mock DNS server on loopback and prints its port,
//! for scripts/compare.sh. Stops on stdin EOF or after an hour.

#[path = "../tests/common/mock.rs"]
mod mock;

use std::io::Read;

fn main() {
    let m = mock::start();
    println!("{}", m.port);
    let _ = std::thread::spawn(|| {
        let mut b = [0u8; 1];
        while std::io::stdin()
            .read(&mut b)
            .map(|n| n > 0)
            .unwrap_or(false)
        {}
        std::process::exit(0);
    });
    std::thread::sleep(std::time::Duration::from_secs(3600));
}
