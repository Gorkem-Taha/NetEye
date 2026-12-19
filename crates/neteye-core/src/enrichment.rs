use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Offline provider / organization attribution for an IP address or resolved domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointEnrichment {
    pub organization: &'static str,
    pub category: &'static str,
}

struct Ipv4CidrOrg {
    network: u32,
    mask: u32,
    organization: &'static str,
    category: &'static str,
}

const fn ipv4_cidr(
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    prefix: u8,
    organization: &'static str,
    category: &'static str,
) -> Ipv4CidrOrg {
    let raw = u32::from_be_bytes([a, b, c, d]);
    let mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    Ipv4CidrOrg {
        network: raw & mask,
        mask,
        organization,
        category,
    }
}

/// Curated offline IPv4 CIDR table for major DNS, Cloud, CDN, AI, Dev, Social, and Gaming
/// providers. Evaluated in order (more specific blocks appear before broader allocations).
const IPV4_ORG_TABLE: &[Ipv4CidrOrg] = &[
    // Privacy / Encrypted DNS resolvers
    ipv4_cidr(1, 1, 1, 0, 24, "Cloudflare DNS", "DNS / Privacy"),
    ipv4_cidr(1, 0, 0, 0, 24, "Cloudflare DNS", "DNS / Privacy"),
    ipv4_cidr(8, 8, 8, 0, 24, "Google Public DNS", "DNS / Cloud"),
    ipv4_cidr(8, 8, 4, 0, 24, "Google Public DNS", "DNS / Cloud"),
    ipv4_cidr(9, 9, 9, 0, 24, "Quad9 DNS", "DNS / Privacy"),
    ipv4_cidr(149, 112, 112, 0, 24, "Quad9 DNS", "DNS / Privacy"),
    ipv4_cidr(194, 242, 2, 0, 24, "Mullvad DNS", "DNS / Privacy"),
    ipv4_cidr(193, 138, 218, 0, 24, "Mullvad", "VPN / Privacy"),
    ipv4_cidr(94, 140, 14, 0, 24, "AdGuard DNS", "DNS / Privacy"),
    ipv4_cidr(94, 140, 15, 0, 24, "AdGuard DNS", "DNS / Privacy"),
    // GitHub
    ipv4_cidr(140, 82, 112, 0, 20, "GitHub", "Developer"),
    ipv4_cidr(185, 199, 108, 0, 22, "GitHub Pages / CDN", "Developer"),
    ipv4_cidr(192, 30, 252, 0, 22, "GitHub", "Developer"),
    // Discord (subset of Cloudflare space; listed before Cloudflare)
    ipv4_cidr(162, 159, 128, 0, 20, "Discord", "Messaging"),
    // Cloudflare CDN / Edge
    ipv4_cidr(104, 16, 0, 0, 12, "Cloudflare", "Cloud / CDN"),
    ipv4_cidr(172, 64, 0, 0, 13, "Cloudflare", "Cloud / CDN"),
    ipv4_cidr(162, 158, 0, 0, 15, "Cloudflare", "Cloud / CDN"),
    ipv4_cidr(188, 114, 96, 0, 20, "Cloudflare", "Cloud / CDN"),
    ipv4_cidr(198, 41, 128, 0, 17, "Cloudflare", "Cloud / CDN"),
    // Google & YouTube
    ipv4_cidr(142, 250, 0, 0, 15, "Google", "Cloud / Tech"),
    ipv4_cidr(172, 217, 0, 0, 16, "Google", "Cloud / Tech"),
    ipv4_cidr(216, 58, 192, 0, 19, "Google", "Cloud / Tech"),
    ipv4_cidr(74, 125, 0, 0, 16, "Google", "Cloud / Tech"),
    ipv4_cidr(34, 0, 0, 0, 9, "Google Cloud", "Cloud / Tech"),
    ipv4_cidr(35, 184, 0, 0, 13, "Google Cloud", "Cloud / Tech"),
    // Microsoft & Azure
    ipv4_cidr(204, 79, 197, 0, 24, "Microsoft", "Cloud / Tech"),
    ipv4_cidr(13, 64, 0, 0, 11, "Microsoft Azure", "Cloud / Tech"),
    ipv4_cidr(20, 0, 0, 0, 11, "Microsoft Azure", "Cloud / Tech"),
    ipv4_cidr(40, 64, 0, 0, 10, "Microsoft Azure", "Cloud / Tech"),
    ipv4_cidr(52, 96, 0, 0, 12, "Microsoft 365", "Cloud / Tech"),
    ipv4_cidr(52, 160, 0, 0, 11, "Microsoft Azure", "Cloud / Tech"),
    // Amazon AWS / CloudFront
    ipv4_cidr(3, 0, 0, 0, 9, "Amazon AWS", "Cloud / CDN"),
    ipv4_cidr(18, 32, 0, 0, 11, "Amazon AWS", "Cloud / CDN"),
    ipv4_cidr(18, 128, 0, 0, 9, "Amazon AWS", "Cloud / CDN"),
    ipv4_cidr(52, 0, 0, 0, 11, "Amazon AWS", "Cloud / CDN"),
    ipv4_cidr(54, 64, 0, 0, 11, "Amazon AWS", "Cloud / CDN"),
    ipv4_cidr(54, 144, 0, 0, 12, "Amazon AWS", "Cloud / CDN"),
    ipv4_cidr(54, 192, 0, 0, 12, "Amazon CloudFront", "Cloud / CDN"),
    // Fastly
    ipv4_cidr(151, 101, 0, 0, 16, "Fastly CDN", "Cloud / CDN"),
    ipv4_cidr(199, 232, 0, 0, 16, "Fastly CDN", "Cloud / CDN"),
    // Akamai
    ipv4_cidr(23, 0, 0, 0, 12, "Akamai CDN", "Cloud / CDN"),
    ipv4_cidr(104, 64, 0, 0, 10, "Akamai CDN", "Cloud / CDN"),
    ipv4_cidr(184, 24, 0, 0, 13, "Akamai CDN", "Cloud / CDN"),
    // Meta (Facebook / Instagram / WhatsApp)
    ipv4_cidr(31, 13, 24, 0, 21, "Meta", "Social / Messaging"),
    ipv4_cidr(31, 13, 64, 0, 18, "Meta", "Social / Messaging"),
    ipv4_cidr(157, 240, 0, 0, 16, "Meta", "Social / Messaging"),
    ipv4_cidr(179, 60, 192, 0, 22, "Meta", "Social / Messaging"),
    // Apple
    ipv4_cidr(17, 0, 0, 0, 8, "Apple", "Cloud / Tech"),
    // Telegram
    ipv4_cidr(91, 108, 4, 0, 22, "Telegram", "Messaging"),
    ipv4_cidr(91, 108, 8, 0, 21, "Telegram", "Messaging"),
    ipv4_cidr(91, 108, 56, 0, 22, "Telegram", "Messaging"),
    ipv4_cidr(149, 154, 160, 0, 20, "Telegram", "Messaging"),
    // Valve / Steam
    ipv4_cidr(155, 133, 224, 0, 19, "Valve / Steam", "Gaming"),
    ipv4_cidr(162, 254, 192, 0, 21, "Valve / Steam", "Gaming"),
    // Hetzner / DigitalOcean / OVH
    ipv4_cidr(49, 12, 0, 0, 15, "Hetzner", "Hosting"),
    ipv4_cidr(65, 21, 0, 0, 16, "Hetzner", "Hosting"),
    ipv4_cidr(78, 46, 0, 0, 15, "Hetzner", "Hosting"),
    ipv4_cidr(88, 198, 0, 0, 16, "Hetzner", "Hosting"),
    ipv4_cidr(95, 216, 0, 0, 15, "Hetzner", "Hosting"),
    ipv4_cidr(116, 202, 0, 0, 15, "Hetzner", "Hosting"),
    ipv4_cidr(135, 181, 0, 0, 16, "Hetzner", "Hosting"),
    ipv4_cidr(64, 225, 0, 0, 16, "DigitalOcean", "Hosting"),
    ipv4_cidr(104, 131, 0, 0, 16, "DigitalOcean", "Hosting"),
    ipv4_cidr(134, 209, 0, 0, 16, "DigitalOcean", "Hosting"),
    ipv4_cidr(138, 68, 0, 0, 16, "DigitalOcean", "Hosting"),
    ipv4_cidr(157, 230, 0, 0, 16, "DigitalOcean", "Hosting"),
    ipv4_cidr(159, 65, 0, 0, 16, "DigitalOcean", "Hosting"),
    ipv4_cidr(167, 99, 0, 0, 16, "DigitalOcean", "Hosting"),
    ipv4_cidr(51, 38, 0, 0, 16, "OVHcloud", "Hosting"),
    ipv4_cidr(51, 68, 0, 0, 16, "OVHcloud", "Hosting"),
    ipv4_cidr(51, 75, 0, 0, 16, "OVHcloud", "Hosting"),
    ipv4_cidr(51, 77, 0, 0, 16, "OVHcloud", "Hosting"),
    ipv4_cidr(51, 83, 0, 0, 16, "OVHcloud", "Hosting"),
    ipv4_cidr(51, 89, 0, 0, 16, "OVHcloud", "Hosting"),
    ipv4_cidr(51, 91, 0, 0, 16, "OVHcloud", "Hosting"),
];

const DOMAIN_ORG_RULES: &[(&str, &str, &str)] = &[
    ("github.com", "GitHub", "Developer"),
    ("githubusercontent.com", "GitHub", "Developer"),
    ("gitlab.com", "GitLab", "Developer"),
    ("npmjs.org", "npm / GitHub", "Developer"),
    ("crates.io", "Rust / crates.io", "Developer"),
    ("archlinux.org", "Arch Linux", "OS / Updates"),
    ("ubuntu.com", "Canonical / Ubuntu", "OS / Updates"),
    ("debian.org", "Debian", "OS / Updates"),
    ("openai.com", "OpenAI", "AI"),
    ("chatgpt.com", "OpenAI", "AI"),
    ("anthropic.com", "Anthropic", "AI"),
    ("claude.ai", "Anthropic", "AI"),
    ("googleapis.com", "Google", "Cloud / Tech"),
    ("google.com", "Google", "Cloud / Tech"),
    ("youtube.com", "YouTube / Google", "Media"),
    ("googlevideo.com", "YouTube / Google", "Media"),
    ("gstatic.com", "Google", "Cloud / Tech"),
    ("cloudflare.com", "Cloudflare", "Cloud / CDN"),
    ("cloudflare-dns.com", "Cloudflare DNS", "DNS / Privacy"),
    ("quad9.net", "Quad9 DNS", "DNS / Privacy"),
    ("mullvad.net", "Mullvad", "VPN / Privacy"),
    ("adguard-dns.com", "AdGuard DNS", "DNS / Privacy"),
    ("microsoft.com", "Microsoft", "Cloud / Tech"),
    ("windowsupdate.com", "Microsoft", "OS / Updates"),
    ("live.com", "Microsoft", "Cloud / Tech"),
    ("office.com", "Microsoft 365", "Cloud / Tech"),
    ("amazonaws.com", "Amazon AWS", "Cloud / CDN"),
    ("cloudfront.net", "Amazon CloudFront", "Cloud / CDN"),
    ("discord.com", "Discord", "Messaging"),
    ("discordapp.com", "Discord", "Messaging"),
    ("discord.gg", "Discord", "Messaging"),
    ("spotify.com", "Spotify", "Media"),
    ("scdn.co", "Spotify", "Media"),
    ("whatsapp.net", "WhatsApp / Meta", "Messaging"),
    ("facebook.com", "Meta", "Social / Messaging"),
    ("fbcdn.net", "Meta", "Social / Messaging"),
    ("instagram.com", "Instagram / Meta", "Social / Messaging"),
    ("telegram.org", "Telegram", "Messaging"),
    ("apple.com", "Apple", "Cloud / Tech"),
    ("icloud.com", "Apple iCloud", "Cloud / Tech"),
    ("steampowered.com", "Valve / Steam", "Gaming"),
    ("steamstatic.com", "Valve / Steam", "Gaming"),
    ("mozilla.org", "Mozilla", "Browser / Updates"),
    ("mozilla.com", "Mozilla", "Browser / Updates"),
    ("proton.me", "Proton", "Privacy / Email"),
    ("protonmail.com", "Proton", "Privacy / Email"),
    ("doubleclick.net", "Google Ads", "Tracker / Ads"),
    ("google-analytics.com", "Google Analytics", "Tracker / Ads"),
];

/// Infers organization & category from a resolved domain name (exact or subdomain match).
pub fn infer_org_from_domain(domain: &str) -> Option<EndpointEnrichment> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }

    for &(suffix, org, cat) in DOMAIN_ORG_RULES {
        if normalized == suffix
            || (normalized.len() > suffix.len()
                && normalized.ends_with(suffix)
                && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.')
        {
            return Some(EndpointEnrichment {
                organization: org,
                category: cat,
            });
        }
    }
    None
}

/// Infers organization & category offline from an IPv4 or IPv6 address (with zero network calls).
pub fn infer_org_from_ip(ip_raw: &str) -> Option<EndpointEnrichment> {
    let stripped = ip_raw.trim().split('%').next().unwrap_or(ip_raw.trim());
    let parsed = stripped.parse::<IpAddr>().ok()?;

    match parsed {
        IpAddr::V4(v4) => infer_org_from_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return infer_org_from_ipv4(mapped);
            }
            infer_org_from_ipv6(v6)
        }
    }
}

fn infer_org_from_ipv4(v4: Ipv4Addr) -> Option<EndpointEnrichment> {
    if v4.is_loopback() {
        return Some(EndpointEnrichment {
            organization: "Localhost",
            category: "Local",
        });
    }
    if v4.is_private() || v4.is_link_local() {
        return Some(EndpointEnrichment {
            organization: "Local Network (LAN)",
            category: "Local",
        });
    }

    let addr_u32 = u32::from(v4);
    for entry in IPV4_ORG_TABLE {
        if (addr_u32 & entry.mask) == entry.network {
            return Some(EndpointEnrichment {
                organization: entry.organization,
                category: entry.category,
            });
        }
    }
    None
}

fn infer_org_from_ipv6(v6: Ipv6Addr) -> Option<EndpointEnrichment> {
    if v6.is_loopback() {
        return Some(EndpointEnrichment {
            organization: "Localhost",
            category: "Local",
        });
    }
    let segs = v6.segments();
    if (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80 {
        return Some(EndpointEnrichment {
            organization: "Local Network (LAN)",
            category: "Local",
        });
    }
    match (segs[0], segs[1]) {
        (0x2606, 0x4700) => Some(EndpointEnrichment {
            organization: "Cloudflare",
            category: "Cloud / CDN",
        }),
        (0x2607, 0xf8b0) | (0x2001, 0x4860) | (0x2a00, 0x1450) => Some(EndpointEnrichment {
            organization: "Google",
            category: "Cloud / Tech",
        }),
        (0x2620, 0x00fe) => Some(EndpointEnrichment {
            organization: "Quad9 DNS",
            category: "DNS / Privacy",
        }),
        (0x2a03, 0x2880) => Some(EndpointEnrichment {
            organization: "Meta",
            category: "Social / Messaging",
        }),
        (0x2a04, 0x4e40..=0x4e42) => Some(EndpointEnrichment {
            organization: "Fastly CDN",
            category: "Cloud / CDN",
        }),
        (0x2600, 0x1400..=0x14ff) => Some(EndpointEnrichment {
            organization: "Akamai CDN",
            category: "Cloud / CDN",
        }),
        _ => None,
    }
}

/// Resolves endpoint organization & category preferring an observed domain name and falling
/// back to offline CIDR intelligence.
pub fn enrich_endpoint(ip_raw: &str, domain: Option<&str>) -> Option<EndpointEnrichment> {
    if let Some(host) = domain
        && let Some(found) = infer_org_from_domain(host)
    {
        return Some(found);
    }
    infer_org_from_ip(ip_raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enriches_major_ipv4_and_ipv6_providers_offline() {
        assert_eq!(
            infer_org_from_ip("1.1.1.1").unwrap().organization,
            "Cloudflare DNS"
        );
        assert_eq!(
            infer_org_from_ip("140.82.121.6").unwrap().organization,
            "GitHub"
        );
        assert_eq!(
            infer_org_from_ip("142.250.185.78").unwrap().organization,
            "Google"
        );
        assert_eq!(
            infer_org_from_ip("192.168.1.1").unwrap().organization,
            "Local Network (LAN)"
        );
        assert_eq!(
            infer_org_from_ip("127.0.0.1").unwrap().organization,
            "Localhost"
        );
        assert_eq!(
            infer_org_from_ip("2606:4700:4700::1111")
                .unwrap()
                .organization,
            "Cloudflare"
        );
        assert_eq!(
            infer_org_from_ip("::ffff:140.82.121.6")
                .unwrap()
                .organization,
            "GitHub"
        );
    }

    #[test]
    fn domain_enrichment_takes_precedence_over_cdn_ip() {
        let enriched = enrich_endpoint("104.18.32.7", Some("api.openai.com")).unwrap();
        assert_eq!(enriched.organization, "OpenAI");
        assert_eq!(enriched.category, "AI");
    }
}
