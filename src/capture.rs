use std::ffi::CString;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

// ponytail: local constants instead of libc::PACKET_FANOUT / libc::SOL_PACKET, which are
// missing or vary across libc versions. Values are stable Linux ABI.
const SOL_PACKET: libc::c_int = 263;
const PACKET_FANOUT: libc::c_int = 18;
const PACKET_FANOUT_HASH: libc::c_int = 0;

/// Open an AF_PACKET SOCK_RAW socket bound to `ifname` with a 1s SO_RCVTIMEO timeout.
/// If `fanout_group` is Some(id) and id != 0, join the PACKET_FANOUT_HASH group `id`
/// via setsockopt(SOL_PACKET, PACKET_FANOUT, (id << 16) | PACKET_FANOUT_HASH) so multiple
/// worker sockets share one flow-hashed fanout group (kernel assigns each joining socket).
pub fn open_capture(ifname: &str, fanout_group: Option<u16>) -> io::Result<OwnedFd> {
    let cname = CString::new(ifname)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        return Err(io::Error::last_os_error());
    }
    let eth_all = (libc::ETH_P_ALL as u16).to_be();
    let raw_fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, eth_all as i32) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = eth_all;
    addr.sll_ifindex = ifindex as i32;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    if let Some(group) = fanout_group {
        if group != 0 {
            let val = fanout_arg(group);
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    SOL_PACKET,
                    PACKET_FANOUT,
                    &val as *const i32 as *const libc::c_void,
                    mem::size_of::<i32>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(fd)
}

/// Exposed for unit tests: encode the PACKET_FANOUT setsockopt argument.
pub fn fanout_arg(group: u16) -> i32 {
    ((group as i32) << 16) | PACKET_FANOUT_HASH
}

const PACKET_STATISTICS: libc::c_int = 6;

/// Linux returns counts accumulated since the previous PACKET_STATISTICS call
/// and resets its counters on read, so callers sum deltas rather than diffing.
#[repr(C)]
struct TpacketStats {
    tp_packets: u32,
    tp_drops: u32,
}

/// Returns `(packets, drops)` accumulated on this AF_PACKET socket since the last call.
pub fn read_packet_stats(fd: std::os::fd::RawFd) -> io::Result<(u32, u32)> {
    let mut st = TpacketStats { tp_packets: 0, tp_drops: 0 };
    let mut len = mem::size_of::<TpacketStats>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_PACKET,
            PACKET_STATISTICS,
            &mut st as *mut TpacketStats as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((st.tp_packets, st.tp_drops))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fanout_arg_encodes_group_in_high_bits() {
        assert_eq!(fanout_arg(1), 1 << 16);
        assert_eq!(fanout_arg(0xFFFF), (0xFFFFu32 << 16) as i32);
        assert_eq!(fanout_arg(0), 0);
    }
}
