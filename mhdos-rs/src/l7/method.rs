use std::fmt;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum L7Method {
    Get,
    Post,
    Head,
    Pps,
    Null,
    Slow,
    Cookie,
    Even,
    Rhex,
    Dyn,
    /// Burst GET capped at 5 sends per worker iteration (legacy `OVH`).
    Ovh,
    /// Large JSON POST (legacy `STRESS`).
    Stress,
    /// XML-RPC pingback POST (legacy `XMLRPC`).
    Xmlrpc,
    /// Search-bot style sequence + GET (legacy `BOT`).
    Bot,
    /// Many-range `Range` header (legacy `APACHE`).
    Apache,
    /// HEAD with random query (legacy `GSB`).
    Gsb,
    /// GET with slow body read (legacy `DOWNLOADER`).
    Downloader,
    /// Paced GET (legacy `AVB`).
    Avb,
    /// Raw TCP double request (legacy `STOMP`; HTTP targets only).
    Stomp,
    /// `.onion` rewritten to a tor2web-style suffix (legacy `TOR`).
    Tor,
    /// Cloudflare UAM-style delay then burst (legacy `CFBUAM`).
    Cfbuam,
    #[cfg(feature = "challenge-bypass")]
    /// Plain session + cookies (legacy `BYPASS`).
    Bypass,
    #[cfg(feature = "challenge-bypass")]
    /// DDoS-Guard cookie priming + GET (legacy `DGB`).
    Dgb,
    #[cfg(feature = "challenge-bypass")]
    /// Best-effort GET + optional helper cookies (legacy `CFB`).
    Cfb,
    #[cfg(feature = "challenge-bypass")]
    /// External `bombardier` via proxy (legacy `BOMB`).
    Bomb,
    #[cfg(feature = "challenge-bypass")]
    /// Bounded inner GET fan-out (legacy `KILLER`; not unbounded threads).
    Killer,
}

impl FromStr for L7Method {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "POST" => Ok(Self::Post),
            "HEAD" => Ok(Self::Head),
            "PPS" => Ok(Self::Pps),
            "NULL" => Ok(Self::Null),
            "SLOW" => Ok(Self::Slow),
            "COOKIE" => Ok(Self::Cookie),
            "EVEN" => Ok(Self::Even),
            "RHEX" => Ok(Self::Rhex),
            "DYN" => Ok(Self::Dyn),
            "OVH" => Ok(Self::Ovh),
            "STRESS" => Ok(Self::Stress),
            "XMLRPC" => Ok(Self::Xmlrpc),
            "BOT" => Ok(Self::Bot),
            "APACHE" => Ok(Self::Apache),
            "GSB" => Ok(Self::Gsb),
            "DOWNLOADER" => Ok(Self::Downloader),
            "AVB" => Ok(Self::Avb),
            "STOMP" => Ok(Self::Stomp),
            "TOR" => Ok(Self::Tor),
            "CFBUAM" => Ok(Self::Cfbuam),
            #[cfg(feature = "challenge-bypass")]
            "BYPASS" => Ok(Self::Bypass),
            #[cfg(feature = "challenge-bypass")]
            "DGB" => Ok(Self::Dgb),
            #[cfg(feature = "challenge-bypass")]
            "CFB" => Ok(Self::Cfb),
            #[cfg(feature = "challenge-bypass")]
            "BOMB" => Ok(Self::Bomb),
            #[cfg(feature = "challenge-bypass")]
            "KILLER" => Ok(Self::Killer),
            _ => Err(format!("unsupported method {s}")),
        }
    }
}

impl fmt::Display for L7Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Head => "HEAD",
            Self::Pps => "PPS",
            Self::Null => "NULL",
            Self::Slow => "SLOW",
            Self::Cookie => "COOKIE",
            Self::Even => "EVEN",
            Self::Rhex => "RHEX",
            Self::Dyn => "DYN",
            Self::Ovh => "OVH",
            Self::Stress => "STRESS",
            Self::Xmlrpc => "XMLRPC",
            Self::Bot => "BOT",
            Self::Apache => "APACHE",
            Self::Gsb => "GSB",
            Self::Downloader => "DOWNLOADER",
            Self::Avb => "AVB",
            Self::Stomp => "STOMP",
            Self::Tor => "TOR",
            Self::Cfbuam => "CFBUAM",
            #[cfg(feature = "challenge-bypass")]
            Self::Bypass => "BYPASS",
            #[cfg(feature = "challenge-bypass")]
            Self::Dgb => "DGB",
            #[cfg(feature = "challenge-bypass")]
            Self::Cfb => "CFB",
            #[cfg(feature = "challenge-bypass")]
            Self::Bomb => "BOMB",
            #[cfg(feature = "challenge-bypass")]
            Self::Killer => "KILLER",
        };
        f.write_str(s)
    }
}

#[cfg(test)]
mod tests {
    use super::L7Method;
    use std::str::FromStr;

    #[test]
    fn tier_a_methods_parse() {
        for (s, m) in [
            ("COOKIE", L7Method::Cookie),
            ("cookie", L7Method::Cookie),
            ("EVEN", L7Method::Even),
            ("RHEX", L7Method::Rhex),
            ("DYN", L7Method::Dyn),
        ] {
            assert_eq!(L7Method::from_str(s).unwrap(), m);
        }
    }

    #[test]
    fn tier_b_methods_parse() {
        for (s, m) in [
            ("OVH", L7Method::Ovh),
            ("STRESS", L7Method::Stress),
            ("XMLRPC", L7Method::Xmlrpc),
            ("BOT", L7Method::Bot),
            ("STOMP", L7Method::Stomp),
        ] {
            assert_eq!(L7Method::from_str(s).unwrap(), m);
        }
    }

    #[test]
    fn cfbuam_parses() {
        assert_eq!(L7Method::from_str("CFBUAM").unwrap(), L7Method::Cfbuam);
    }

    #[cfg(feature = "challenge-bypass")]
    #[test]
    fn challenge_methods_parse() {
        for (s, m) in [
            ("BYPASS", L7Method::Bypass),
            ("DGB", L7Method::Dgb),
            ("CFB", L7Method::Cfb),
            ("BOMB", L7Method::Bomb),
            ("KILLER", L7Method::Killer),
        ] {
            assert_eq!(L7Method::from_str(s).unwrap(), m);
        }
    }
}
