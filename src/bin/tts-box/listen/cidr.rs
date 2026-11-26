//! Host-edge IPv4/IPv6 CIDR parsing and peer IP allowlist matching (`contract/boxes.md` §5, §6.7).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CidrNet {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl CidrNet {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let Some((ip_str, prefix_str)) = raw.split_once('/') else {
            return Err(format!("invalid CIDR {raw:?}: missing '/<prefix>'"));
        };
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid CIDR {raw:?}: invalid prefix length"));
        }
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| format!("invalid CIDR {raw:?}: prefix out of range"))?;
        if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
            if prefix > 32 {
                return Err(format!("invalid IPv4 CIDR {raw:?}: prefix exceeds 32"));
            }
            return Ok(Self::V4 {
                net: u32::from_be_bytes(v4.octets()),
                prefix,
            });
        }
        if let Ok(v6) = ip_str.parse::<Ipv6Addr>() {
            if prefix > 128 {
                return Err(format!("invalid IPv6 CIDR {raw:?}: prefix exceeds 128"));
            }
            return Ok(Self::V6 {
                net: u128::from_be_bytes(v6.octets()),
                prefix,
            });
        }
        Err(format!("invalid CIDR {raw:?}: invalid IP address"))
    }

    pub(crate) fn contains(self, peer: IpAddr) -> bool {
        match (self, normalize_ip(peer)) {
            (Self::V4 { net, prefix }, IpAddr::V4(v4)) => {
                if prefix == 0 {
                    true
                } else {
                    let shift = 32 - u32::from(prefix);
                    (u32::from_be_bytes(v4.octets()) >> shift) == (net >> shift)
                }
            }
            (Self::V6 { net, prefix }, IpAddr::V6(v6)) => {
                if prefix == 0 {
                    true
                } else {
                    let shift = 128 - u32::from(prefix);
                    (u128::from_be_bytes(v6.octets()) >> shift) == (net >> shift)
                }
            }
            (Self::V4 { .. }, IpAddr::V6(_)) | (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

pub(crate) fn cidr_list_allows(cidrs: &[CidrNet], peer: IpAddr) -> bool {
    let normalized = normalize_ip(peer);
    cidrs.iter().any(|cidr| cidr.contains(normalized))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{CidrNet, cidr_list_allows, normalize_ip};

    #[test]
    fn parses_cidrs_normalizes_ipv4_mapped_ipv6_and_handles_prefix_bounds() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let lo4: IpAddr = "127.0.0.1".parse().unwrap();
        let lo6: IpAddr = "::1".parse().unwrap();
        assert_eq!(normalize_ip(mapped), lo4);
        assert_eq!(normalize_ip(lo6), lo6);

        let c_lo4 = CidrNet::parse("127.0.0.1/32").unwrap();
        assert!(c_lo4.contains(lo4));
        assert!(c_lo4.contains(mapped));
        assert!(!c_lo4.contains("127.0.0.2".parse().unwrap()));
        assert!(!c_lo4.contains(lo6));

        let c_priv = CidrNet::parse("10.1.2.3/8").unwrap();
        assert!(c_priv.contains("10.255.255.254".parse().unwrap()));
        assert!(!c_priv.contains("11.0.0.1".parse().unwrap()));

        let c_all4 = CidrNet::parse("0.0.0.0/0").unwrap();
        assert!(c_all4.contains("203.0.113.9".parse().unwrap()));
        assert!(c_all4.contains(mapped));
        assert!(!c_all4.contains(lo6));

        let c_all6 = CidrNet::parse("::/0").unwrap();
        assert!(c_all6.contains(lo6));
        assert!(c_all6.contains("2001:db8::42".parse().unwrap()));
        assert!(!c_all6.contains(lo4));

        let c_v6 = CidrNet::parse("2001:db8::/32").unwrap();
        assert!(c_v6.contains("2001:db8:abcd::1".parse().unwrap()));
        assert!(!c_v6.contains("2001:db9::1".parse().unwrap()));
        assert!(cidr_list_allows(&[c_v6, c_lo4], mapped) && !cidr_list_allows(&[c_v6, c_lo4], lo6));

        for bad in [
            "",
            "127.0.0.1",
            "127.0.0.1/",
            "999.0.0.1/24",
            "127.0.0.1/33",
            "127.0.0.1/-1",
            "127.0.0.1/+8",
            "::1/129",
            "[::1]/128",
            "not-an-ip/16",
        ] {
            assert!(CidrNet::parse(bad).is_err(), "expected {bad:?} to fail");
        }
    }
}
