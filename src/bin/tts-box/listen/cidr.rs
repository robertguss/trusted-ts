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

pub(crate) fn resolve_client_ip(
    socket_peer: IpAddr,
    headers: &[(String, String)],
    trusted_proxies: Option<&[CidrNet]>,
) -> IpAddr {
    let norm_peer = normalize_ip(socket_peer);
    let Some(proxies) = trusted_proxies else {
        return norm_peer;
    };
    if !cidr_list_allows(proxies, norm_peer) {
        return norm_peer;
    }
    for (k, v) in headers.iter().rev() {
        if !k.eq_ignore_ascii_case("x-forwarded-for") {
            continue;
        }
        for hop in v.rsplit(',') {
            let trimmed = hop.trim_matches(|c: char| c.is_ascii_whitespace());
            let Ok(ip) = trimmed.parse::<IpAddr>() else {
                return norm_peer;
            };
            let norm_hop = normalize_ip(ip);
            if !cidr_list_allows(proxies, norm_hop) {
                return norm_hop;
            }
        }
    }
    norm_peer
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{CidrNet, cidr_list_allows, normalize_ip, resolve_client_ip};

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

    #[test]
    fn resolves_client_ip_right_to_left_with_anti_spoofing_and_fail_closed_hops() {
        let proxies = [
            CidrNet::parse("127.0.0.1/32").unwrap(),
            CidrNet::parse("10.0.0.0/8").unwrap(),
            CidrNet::parse("2001:db8:ffff::/48").unwrap(),
        ];
        let lo_mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let lo4: IpAddr = "127.0.0.1".parse().unwrap();
        let untrusted_peer: IpAddr = "198.51.100.42".parse().unwrap();
        let client_ip: IpAddr = "203.0.113.10".parse().unwrap();

        let hdrs = vec![(
            "X-Forwarded-For".to_string(),
            "1.2.3.4, 203.0.113.10, 10.1.2.3".to_string(),
        )];
        assert_eq!(resolve_client_ip(lo_mapped, &hdrs, None), lo4);
        assert_eq!(
            resolve_client_ip(untrusted_peer, &hdrs, Some(&proxies)),
            untrusted_peer
        );
        assert_eq!(
            resolve_client_ip(lo_mapped, &hdrs, Some(&proxies)),
            client_ip
        );

        // Multi-header wire order + far-left garbage ignored once first untrusted hop is reached.
        let multi = vec![
            (
                "x-forwarded-for".to_string(),
                "spoofed-not-an-ip, ::ffff:203.0.113.10".to_string(),
            ),
            ("x-other".to_string(), "ignored".to_string()),
            (
                "X-FORWARDED-FOR".to_string(),
                "10.0.0.1, 10.0.0.2".to_string(),
            ),
        ];
        assert_eq!(resolve_client_ip(lo4, &multi, Some(&proxies)), client_ip);

        // Malformed or empty hop encountered during right-to-left walk fails closed to socket peer.
        for bad_xff in [
            "",
            "203.0.113.10, ",
            "203.0.113.10, bogus",
            "203.0.113.10, 10.0.0.1, [::1]",
        ] {
            let h = vec![("x-forwarded-for".to_string(), bad_xff.to_string())];
            assert_eq!(
                resolve_client_ip(lo_mapped, &h, Some(&proxies)),
                lo4,
                "expected fail-closed for {bad_xff:?}"
            );
        }

        // All hops trusted or no XFF header -> normalized socket peer.
        let all_trusted = vec![(
            "x-forwarded-for".to_string(),
            "10.9.8.7, 2001:db8:ffff::1".to_string(),
        )];
        assert_eq!(
            resolve_client_ip(lo_mapped, &all_trusted, Some(&proxies)),
            lo4
        );
        assert_eq!(resolve_client_ip(lo_mapped, &[], Some(&proxies)), lo4);
    }
}
