//! A partial implementation of Yarrp in Rust on top of caracat.
//! The CLI interface should be identical, but not all flags are implemented.
//! See https://github.com/cmand/yarrp for the original tool.
//! Run with `cargo run --example yarrp -- --help`.
use caracat::rate_limiter::RateLimiter;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread::{self, sleep};
use std::time::Duration;

use anyhow::{bail, Result};
use caracat::models::{Probe, L4};
use caracat::rate_limiter::RateLimitingMethod;
use caracat::receiver::Receiver;
use caracat::sender::Sender;
use caracat::utilities::get_default_interface;
use clap::Parser;
use ip_network::IpNetwork;
use libm::{exp, lgamma, log};
use log::LevelFilter;
use log::{error, info};
use pnet::util::MacAddr;
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};
use strum::Display;

// http://www.masaers.com/2013/10/08/Implementing-Poisson-pmf.html
fn poisson_pmf(k: f64, lambda: f64) -> f64 {
    exp(k * log(lambda) - lgamma(k + 1.0) - lambda)
}

#[allow(non_camel_case_types, clippy::upper_case_acronyms)]
#[derive(Copy, Clone, Debug, Display, clap::ValueEnum)]
#[strum(serialize_all = "lowercase")]
enum ProbeType {
    ICMP,
    ICMP_REPLY,
    TCP_SYN,
    TCP_ACK,
    UDP,
    ICMP6,
    UDP6,
    TCP6_SYN,
    TCP6_ACK,
}

impl From<ProbeType> for L4 {
    /// Convert Yarrp probe type to caracat probe type.
    fn from(value: ProbeType) -> Self {
        match value {
            ProbeType::ICMP => L4::ICMP,
            ProbeType::ICMP6 => L4::ICMPv6,
            ProbeType::UDP => L4::UDP,
            _ => todo!("Probe type not implemented in caracat"),
        }
    }
}

/// Pseudo-random permutation of `0..n` in constant memory, so that the probing space is
/// never materialized: a full-period LCG modulo the next power of two (`a ≡ 1 mod 4`,
/// `c` odd), whose output goes through a bijective mix (the low bits of a power-of-two
/// LCG are not random), and the values `>= n` are skipped (cycle walking).
struct Permutation {
    n: u64,
    bits: u32,
    mask: u64,
    a: u64,
    c: u64,
    m1: u64,
    m2: u64,
    state: u64,
    emitted: u64,
}

impl Permutation {
    fn new(n: u64, seed: u64) -> Permutation {
        let size = n.max(1).next_power_of_two();
        let mut rng = SmallRng::seed_from_u64(seed);
        Permutation {
            n,
            bits: size.trailing_zeros(),
            mask: size - 1,
            a: (rng.random::<u64>() << 2) | 1,
            c: rng.random::<u64>() | 1,
            m1: rng.random::<u64>() | 1,
            m2: rng.random::<u64>() | 1,
            state: rng.random::<u64>() & (size - 1),
            emitted: 0,
        }
    }

    /// A bijection of `0..2^bits` (xorshifts and odd multiplications modulo `2^bits`).
    fn mix(&self, mut x: u64) -> u64 {
        let shift = self.bits / 2 + 1;
        x ^= x >> shift;
        x = x.wrapping_mul(self.m1) & self.mask;
        x ^= x >> shift;
        x = x.wrapping_mul(self.m2) & self.mask;
        x ^ (x >> shift)
    }
}

impl Iterator for Permutation {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        if self.emitted == self.n {
            return None;
        }
        loop {
            let value = self.mix(self.state);
            self.state = self.a.wrapping_mul(self.state).wrapping_add(self.c) & self.mask;
            if value < self.n {
                self.emitted += 1;
                return Some(value);
            }
        }
    }
}

/// Iterates randomly over the (prefix, ttl) space.
struct ProbingSpace {
    permutor: Permutation,
    prefixes: Vec<IpNetwork>,
    ttls: Vec<u8>,
}

impl ProbingSpace {
    pub fn new(prefixes: Vec<IpNetwork>, ttls: Vec<u8>, seed: u64) -> ProbingSpace {
        let permutor = Permutation::new((prefixes.len() * ttls.len()) as u64, seed);
        ProbingSpace {
            permutor,
            prefixes,
            ttls,
        }
    }

    fn get(&self, index: usize) -> (IpNetwork, u8) {
        let (index, coordinate) = (index / self.prefixes.len(), index % self.prefixes.len());
        let prefix = self.prefixes[coordinate];
        let (_, coordinate) = (index / self.ttls.len(), index % self.ttls.len());
        let ttl = self.ttls[coordinate];
        (prefix, ttl)
    }
}

impl Iterator for ProbingSpace {
    type Item = (IpNetwork, u8);

    fn next(&mut self) -> Option<Self::Item> {
        self.permutor.next().map(|index| self.get(index as usize))
    }
}

/// A partial implementation of Yarrp on top of caracat.
#[derive(Parser, Debug)]
#[command(author, version, long_about = None)]
struct Args {
    /// Output file [default: output.yrp].
    #[arg(short = 'o', long = "output", default_value = "output.yrp")]
    output: PathBuf,
    /// Probe type.
    #[arg(short = 't', long = "type", default_value_t = ProbeType::ICMP)]
    probe_type: ProbeType,
    /// Scan rate in pps.
    #[arg(short = 'r', long, default_value_t = 10)]
    rate: u64,
    /// Number of probes to issue [default: unlimited].
    #[arg(short = 'c', long)]
    count: Option<u64>,
    /// Verbose [default: off].
    #[arg(short = 'v', long, default_value_t = false)]
    verbose: bool,
    /// Seed [default: random].
    #[arg(short = 'S', long)]
    seed: Option<u64>,
    /// Source address of probes [default: auto].
    #[arg(short = 'a', long)]
    srcaddr4: Option<Ipv4Addr>,
    /// Source v6 address of probes [default: auto].
    #[arg(long)]
    srcaddr6: Option<Ipv6Addr>,
    /// Transport dst port.
    #[arg(short = 'p', long, default_value_t = 80)]
    port: u16,
    /// Don't send probes [default: off].
    #[arg(short = 'T', long, default_value_t = false)]
    test: bool,
    /// Prober instance.
    #[arg(short = 'E', long, default_value_t = 0)]
    instance: u16,
    /// Input target file [default: none].
    #[arg(short = 'i', long)]
    input: PathBuf,
    /// BGP table [default: none].
    #[arg(short = 'b', long)]
    bgp: Option<PathBuf>,
    /// Prefix blocklist [default: none].
    #[arg(short = 'B', long)]
    blocklist: Option<PathBuf>,
    /// Entire IPv4/IPv6 Internet [default: off].
    #[arg(short = 'Q', long, default_value_t = false)]
    entire: bool,
    /// Minimum TTL.
    #[arg(short = 'l', long, default_value_t = 1)]
    minttl: u8,
    /// Maximum TTL.
    #[arg(short = 'm', long, default_value_t = 16)]
    maxttl: u8,
    /// Fill mode maxttl [default: none].
    #[arg(short = 'F', long)]
    fillmode: Option<u8>,
    /// Scan sequentially [default: random].
    #[arg(short = 's', long, default_value_t = false)]
    sequential: bool,
    /// Neighborhood TTL [default: none].
    #[arg(short = 'n', long)]
    neighborhood: Option<u8>,
    /// Poisson TTLs [default: uniform].
    #[arg(short = 'Z', long)]
    poisson: Option<f64>,
    /// Network interface.
    #[arg(short = 'I', long, default_value_t = get_default_interface())]
    interface: String,
    /// MAC of gateway router [default: auto].
    #[arg(short = 'G', long)]
    dstmac: Option<MacAddr>,
    /// MAC of probing host [default: auto].
    #[arg(short = 'M', long)]
    srcmac: Option<MacAddr>,
    /// Granularity to probe input subnets [default: none].
    #[arg(short = 'g', long)]
    granularity: Option<u8>,
    /// Ext Header number to add [default: none].
    #[arg(short = 'X', long)]
    v6eh: Option<u8>,
    // /// Probes a target in each /24 (IPv4), or each /48 (IPv6), of the specified subnets.
    // TODO: Implement subnet splitting.
    // targets: Option<Vec<String>>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    if args.verbose {
        env_logger::builder()
            .filter_level(LevelFilter::Trace)
            .init();
    } else {
        env_logger::builder().filter_level(LevelFilter::Info).init();
    }

    if args.bgp.is_some() {
        bail!("--bgp is not implemented")
    }

    if args.blocklist.is_some() {
        bail!("--blocklist is not implemented")
    }

    if args.entire {
        bail!("--entire is not implemented")
    }

    if args.fillmode.is_some() {
        bail!("--fillmode is not implemented")
    }

    if args.granularity.is_some() {
        bail!("--granularity is not implemented")
    }

    if args.neighborhood.is_some() {
        bail!("--neighborhood is not implemented")
    }

    if args.sequential {
        bail!("--sequential is not implemented")
    }

    if args.srcmac.is_some() {
        bail!("--srcmac is not implemented (determined automatically by caracat)")
    }

    if args.dstmac.is_some() {
        bail!("--dstmac is not implemented (determined automatically by caracat)")
    }

    if args.v6eh.is_some() {
        bail!("--v6eh is not implemented")
    }

    let mut rng = match args.seed {
        None => rand::make_rng(),
        Some(seed) => SmallRng::seed_from_u64(seed),
    };

    let protocol = L4::from(args.probe_type);
    let ttls: Vec<u8> = (args.minttl..args.maxttl).collect();

    let input = BufReader::new(File::open(args.input)?);
    let mut output = BufWriter::new(File::create(args.output)?);

    let prefixes = input
        .lines()
        .map_while(Result::ok)
        .flat_map(|line| IpNetwork::from_str(&line))
        .collect();

    let space = ProbingSpace::new(prefixes, ttls, rng.random());

    let mut probes: Box<dyn Iterator<Item = Probe>>;
    probes = Box::new(space.map(|(prefix, ttl)| Probe {
        dst_addr: prefix.network_address(), // TODO: prefix splitting + "flow mapping"
        src_port: 24000,
        dst_port: args.port,
        ttl,
        protocol,
    }));

    let lambda = args.poisson.unwrap_or(0.);
    if lambda > 0. {
        probes = Box::new(probes.filter(move |probe| {
            let p = poisson_pmf(probe.ttl as f64, lambda);
            rng.random::<f64>() <= p
        }));
    }

    let mut rate_limiter = RateLimiter::new(args.rate, 1, RateLimitingMethod::Auto);
    let mut sender = Sender::new(
        &args.interface,
        args.srcaddr4,
        args.srcaddr6,
        args.instance,
        false,
    )?;
    let mut receiver = Receiver::new_batch(&args.interface)?;

    // TODO: Simpler solution to signal the receive thread to stop?
    let stopped = Arc::new(Mutex::new(false));
    let stopped_thr = stopped.clone();

    let receive_loop = thread::spawn(move || loop {
        let result = receiver.next_reply();
        match result {
            Ok(reply) => {
                // https://github.com/cmand/yarrp/blob/master/icmp.cpp#L344
                // trgt, sec, usec, type, code, ttl, hop, rtt, ipid, psize, rsize, rttl, rtos
                write!(
                    output,
                    "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
                    reply.probe_dst_addr,
                    reply.capture_timestamp.as_secs(),
                    reply.capture_timestamp.subsec_micros(),
                    reply.reply_icmp_type,
                    reply.reply_icmp_code,
                    reply.probe_ttl,
                    reply.reply_src_addr,
                    reply.rtt * 100,
                    reply.probe_id,
                    reply.probe_size,
                    reply.reply_size,
                    reply.reply_ttl,
                    0, // TODO: rtos
                    0, // TODO: mpls
                    0, // TODO: count
                )
                .unwrap();
            }
            Err(error) => match error.downcast_ref::<pcap::Error>() {
                Some(error) => match error {
                    pcap::Error::TimeoutExpired => {}
                    _ => error!("{:?}", error),
                },
                None => {
                    error!("{:?}", error)
                }
            },
        }
        if *stopped_thr.lock().unwrap() {
            break;
        }
    });

    if let Some(count) = args.count {
        probes = Box::new(probes.take(count as usize));
    }

    for probe in probes {
        sender.send(&probe)?;
        rate_limiter.wait();
    }

    info!("Waiting for replies...");
    sleep(Duration::from_secs(1));

    *stopped.lock().unwrap() = true;
    receive_loop.join().unwrap();

    Ok(())
}
