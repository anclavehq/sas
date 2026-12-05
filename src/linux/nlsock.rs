//! Blocking request/response over a netlink socket, shared by nftables, rtnetlink and
//! generic netlink. Used only at boot and on reconnect, never per request.

use core::ops::Range;

use super::sys::{self, Errno, Fd};
use crate::netlink::{self as nl, Message, NLMSG_ERROR};

pub const NETLINK_ROUTE: i32 = 0;
pub const NETLINK_NETFILTER: i32 = 12;
pub const NETLINK_GENERIC: i32 = 16;
const NLMSG_DONE: u16 = 3;
const SOL_NETLINK: i32 = 270;
const NETLINK_CAP_ACK: i32 = 10;
const REPLY_TIMEOUT_SECONDS: i64 = 2;
const ETIMEDOUT: i32 = 110;
/// Kernel dump messages never exceed NLMSG_GOODSIZE (at most 8 KiB) when the reader
/// keeps offering a buffer of this size.
pub const RECEIVE_BUFFER: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    Socket(Errno),
    Send(Errno),
    Receive(Errno),
    Rejected { errno: i32, seq: u32 },
    BufferTooSmall,
    Protocol,
}

pub struct NetlinkSocket(Fd);

impl NetlinkSocket {
    pub fn open(protocol: i32) -> Result<Self, NetError> {
        let fd = sys::socket(sys::AF_NETLINK, sys::SOCK_RAW | sys::SOCK_CLOEXEC, protocol)
            .map_err(NetError::Socket)?;
        sys::setsockopt(&fd, SOL_NETLINK, NETLINK_CAP_ACK, &1i32.to_ne_bytes())
            .map_err(NetError::Socket)?;
        let mut timeout = [0u8; 16];
        timeout[..8].copy_from_slice(&REPLY_TIMEOUT_SECONDS.to_ne_bytes());
        sys::setsockopt(&fd, sys::SOL_SOCKET, sys::SO_RCVTIMEO, &timeout)
            .map_err(NetError::Socket)?;
        Ok(NetlinkSocket(fd))
    }

    pub fn send(&self, bytes: &[u8]) -> Result<(), NetError> {
        let sent = sys::send_to_kernel(&self.0, bytes).map_err(NetError::Send)?;
        if sent != bytes.len() {
            return Err(NetError::Protocol);
        }
        Ok(())
    }

    fn receive<'b>(&self, buf: &'b mut [u8], flags: u32) -> Result<Option<&'b [u8]>, NetError> {
        loop {
            match sys::recv(&self.0, buf, flags | sys::MSG_TRUNC) {
                Ok(len) if len > buf.len() => return Err(NetError::Protocol),
                Ok(len) => return Ok(Some(&buf[..len])),
                Err(Errno(sys::EINTR)) => continue,
                Err(Errno(sys::EAGAIN)) if flags & sys::MSG_DONTWAIT != 0 => return Ok(None),
                Err(Errno(sys::EAGAIN)) => return Err(NetError::Receive(Errno(ETIMEDOUT))),
                Err(e) => return Err(NetError::Receive(e)),
            }
        }
    }

    /// Waits for one ACK per sequence number in `seqs`, then drains whatever is left.
    /// Any error reply, or an ACK for a sequence number not sent, fails the call.
    pub fn wait_acks(&self, seqs: Range<u32>) -> Result<(), NetError> {
        let mut buf = [0u8; RECEIVE_BUFFER];
        let mut acked = 0;
        while acked < seqs.len() {
            if let Some(bytes) = self.receive(&mut buf, 0)? {
                acked += count_acks(bytes, &seqs)?;
            }
        }
        while let Some(bytes) = self.receive(&mut buf, sys::MSG_DONTWAIT)? {
            count_acks(bytes, &seqs)?;
        }
        Ok(())
    }

    /// Reads a dump reply for `seq` until NLMSG_DONE, handing every data message to `f`.
    pub fn read_dump(&self, seq: u32, mut f: impl FnMut(&Message)) -> Result<(), NetError> {
        let mut buf = [0u8; RECEIVE_BUFFER];
        loop {
            let Some(bytes) = self.receive(&mut buf, 0)? else {
                continue;
            };
            for message in nl::messages(bytes) {
                if message.seq != seq {
                    continue;
                }
                match message.kind {
                    NLMSG_DONE => return Ok(()),
                    NLMSG_ERROR => match nl::error_code(message.payload) {
                        Some(0) => {}
                        Some(errno) => return Err(NetError::Rejected { errno, seq }),
                        None => return Err(NetError::Protocol),
                    },
                    _ => f(&message),
                }
            }
        }
    }
}

fn count_acks(bytes: &[u8], seqs: &Range<u32>) -> Result<usize, NetError> {
    let mut acked = 0;
    for message in nl::messages(bytes) {
        if message.kind != NLMSG_ERROR {
            continue;
        }
        match nl::error_code(message.payload) {
            Some(0) if seqs.contains(&message.seq) => acked += 1,
            Some(0) => return Err(NetError::Protocol),
            Some(errno) => {
                return Err(NetError::Rejected {
                    errno,
                    seq: message.seq,
                })
            }
            None => return Err(NetError::Protocol),
        }
    }
    Ok(acked)
}

/// Sends one request that carries NLM_F_ACK and waits for its ACK.
pub fn request(protocol: i32, message: &[u8], seq: u32) -> Result<(), NetError> {
    let socket = NetlinkSocket::open(protocol)?;
    socket.send(message)?;
    socket.wait_acks(seq..seq + 1)
}
