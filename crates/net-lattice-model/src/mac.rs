//! Canonical hardware address model from Link Lattice.

pub use link_lattice_model::MacAddress;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_and_neighbor_use_the_canonical_mac_type() {
        let address = link_lattice_model::MacAddress::new([2, 0, 0, 0, 0, 1]);
        let net_address: MacAddress = address;
        let root_address: crate::MacAddress = net_address;
        assert_eq!(root_address, address);
        assert_eq!(<[u8; 6]>::from(root_address), [2, 0, 0, 0, 0, 1]);
    }
}
