use super::nlsock::{NetError, NetlinkSocket, NETLINK_NETFILTER};
use crate::nft::Encoded;

/// Sends one nftables transaction and waits until the kernel acknowledges every
/// message. Any rejection means the kernel rolled the whole batch back.
pub fn apply(batch: &Encoded) -> Result<(), NetError> {
    let socket = NetlinkSocket::open(NETLINK_NETFILTER)?;
    socket.send(batch.bytes)?;
    socket.wait_acks(batch.first_acked_seq..batch.first_acked_seq + batch.acked_messages)
}
