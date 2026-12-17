pub use cap_potentia_core::CapabilityProvider;

cap_potentia_core::capabilities! {
    /// Runtime-dependent operating system features that cannot be expressed
    /// through Rust trait implementation alone.
    ///
    /// Distinct from provider traits: a backend either implements
    /// `RouteProvider` or it doesn't, and that's fixed at compile time.
    /// Whether the *running* kernel has, say, VRF support enabled is a fact
    /// about the current machine, not the crate — see ARCHITECTURE.md's
    /// `net-lattice-platform` section.
    ///
    /// Capabilities describe the backend's view when queried; callers should
    /// still handle operation errors because permissions or system
    /// configuration may change later. Use the capability for the event
    /// domain a watcher selects; [`Capability::MONITORING`] is the aggregate
    /// that means every currently modeled event domain is deliverable.
    /// For example:
    ///
    /// ```ignore
    /// if lattice.supports(Capability::ROUTE_MONITORING) {
    ///     let watcher = lattice.watch_filtered(EventFilter::none().routes())?;
    /// }
    /// ```
    pub Capability: u64 {
        /// The backend supports IPv6 for this domain.
        IPV6 = 1 << 0,
        /// The backend supports VRF (virtual routing and forwarding).
        VRF = 1 << 1,
        /// The backend supports network namespaces.
        NAMESPACES = 1 << 2,
        /// The backend delivers native route-change notifications.
        ROUTE_MONITORING = 1 << 3,
        /// The backend can replace resolver configuration through a supported
        /// operating-system mechanism.
        DNS_MUTATION = 1 << 4,
        /// The backend can request an interface's administrative up/down
        /// state through a supported operating-system mechanism.
        ///
        /// This is a feature gate, not proof that the current process has the
        /// privilege or policy permission to change the interface.
        INTERFACE_ADMIN_STATE = 1 << 5,
        /// The backend can request an interface MTU through a supported
        /// operating-system mechanism.
        ///
        /// This is a feature gate, not proof that the current process has the
        /// privilege or policy permission to change the interface.
        INTERFACE_MTU = 1 << 6,
        /// The backend delivers native interface-change notifications.
        INTERFACE_MONITORING = 1 << 7,
        /// The backend delivers native neighbor-table change notifications.
        NEIGHBOR_MONITORING = 1 << 8,
        /// The backend delivers native interface-address change notifications.
        ADDRESS_MONITORING = 1 << 9,
        /// The backend can add and remove static ARP/NDP neighbor entries
        /// through a supported operating-system mechanism.
        ///
        /// This is a feature gate, not proof that the current process has the
        /// privilege or policy permission to change a neighbor entry.
        NEIGHBOR_MUTATION = 1 << 10,
        /// The backend can add and remove routes through a supported
        /// operating-system mechanism.
        ///
        /// This is a feature gate, not proof that the current process has the
        /// privilege or policy permission to change a route.
        ROUTE_MUTATION = 1 << 11,
        /// The backend can replace its managed native-firewall policy
        /// through a supported operating-system mechanism (Linux nftables,
        /// Windows WFP, macOS pf).
        ///
        /// This is a feature gate, not proof that the current process has the
        /// privilege or policy permission to change firewall state.
        FIREWALL_MUTATION = 1 << 12,
    }
}

impl Capability {
    /// Every currently modeled event domain is deliverable by the backend.
    /// This is an aggregate, not another native flag.
    pub const MONITORING: Self = Self::ROUTE_MONITORING
        .union(Self::INTERFACE_MONITORING)
        .union(Self::NEIGHBOR_MONITORING)
        .union(Self::ADDRESS_MONITORING);
}

#[cfg(test)]
mod tests {
    use super::Capability;

    #[test]
    fn interface_configuration_capabilities_are_distinct_feature_gates() {
        assert_ne!(
            Capability::INTERFACE_ADMIN_STATE.bits(),
            Capability::INTERFACE_MTU.bits()
        );
        assert!(!Capability::INTERFACE_ADMIN_STATE.contains(Capability::INTERFACE_MTU));
    }

    #[test]
    fn aggregate_is_not_an_independent_registered_flag() {
        use cap_potentia_core::DescribedSet;

        assert_eq!(Capability::MONITORING.count(), 4);
        assert!(Capability::ALL.contains(Capability::MONITORING));
        assert_eq!(Capability::named("MONITORING"), None);
        assert_eq!(
            Capability::named("NEIGHBOR_MONITORING"),
            Some(Capability::NEIGHBOR_MONITORING)
        );
        assert!(Capability::from_bits(1 << 13).is_none());
    }

    #[test]
    fn monitoring_aggregate_requires_every_event_domain() {
        let partial = Capability::ROUTE_MONITORING
            | Capability::INTERFACE_MONITORING
            | Capability::ADDRESS_MONITORING;
        assert!(!partial.contains(Capability::MONITORING));
        assert!((partial | Capability::NEIGHBOR_MONITORING).contains(Capability::MONITORING));
    }

    #[test]
    fn neighbor_mutation_is_a_distinct_bit_outside_the_monitoring_aggregate() {
        assert_ne!(
            Capability::NEIGHBOR_MUTATION.bits(),
            Capability::NEIGHBOR_MONITORING.bits()
        );
        assert!(!Capability::MONITORING.contains(Capability::NEIGHBOR_MUTATION));
        assert!(!Capability::NEIGHBOR_MUTATION.contains(Capability::NEIGHBOR_MONITORING));
    }

    #[test]
    fn route_mutation_is_a_distinct_bit_outside_the_monitoring_aggregate() {
        assert_ne!(
            Capability::ROUTE_MUTATION.bits(),
            Capability::ROUTE_MONITORING.bits()
        );
        assert!(!Capability::MONITORING.contains(Capability::ROUTE_MUTATION));
        assert!(!Capability::ROUTE_MUTATION.contains(Capability::ROUTE_MONITORING));
    }
}
