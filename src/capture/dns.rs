use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Parse a raw DNS UDP payload (response packet, QR=1) and return all `(IpAddr, domain_name)`
/// mappings found in A (type 1) and AAAA (type 28) answer records.
pub fn parse_dns_response(payload: &[u8]) -> Vec<(IpAddr, String)> {
    let mut results = Vec::new();
    if payload.len() < 12 {
        return results;
    }

    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    // QR bit (0x8000) must be 1 (response), RCODE (0x000F) must be 0 (NOERROR)
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return results;
    }

    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    if ancount == 0 {
        return results;
    }

    let mut offset = 12usize;
    let mut query_name = String::new();

    // Skip Question section (capture first question name as fallback for CNAME chains)
    for i in 0..qdcount {
        let Some((name, next)) = read_dns_name(payload, offset, 0) else {
            return results;
        };
        if i == 0 {
            query_name = name;
        }
        offset = next + 4; // QTYPE (2) + QCLASS (2)
        if offset > payload.len() {
            return results;
        }
    }

    // Parse Answer section
    for _ in 0..ancount {
        let Some((rr_name, next)) = read_dns_name(payload, offset, 0) else {
            break;
        };
        offset = next;
        if offset + 10 > payload.len() {
            break;
        }
        let rtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let rdlength = u16::from_be_bytes([payload[offset + 8], payload[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > payload.len() {
            break;
        }

        let domain = if !query_name.is_empty() {
            query_name.clone()
        } else {
            rr_name
        };

        if rtype == 1 && rdlength == 4 {
            // A record (IPv4)
            let ip = IpAddr::V4(Ipv4Addr::new(
                payload[offset],
                payload[offset + 1],
                payload[offset + 2],
                payload[offset + 3],
            ));
            if !domain.is_empty() {
                results.push((ip, domain));
            }
        } else if rtype == 28 && rdlength == 16 {
            // AAAA record (IPv6)
            let mut b = [0u8; 16];
            b.copy_from_slice(&payload[offset..offset + 16]);
            let ip = IpAddr::V6(Ipv6Addr::from(b));
            if !domain.is_empty() {
                results.push((ip, domain));
            }
        }

        offset += rdlength;
    }

    results
}

fn read_dns_name(pkt: &[u8], mut offset: usize, depth: u8) -> Option<(String, usize)> {
    if depth > 8 || offset >= pkt.len() {
        return None;
    }
    let mut labels = Vec::new();
    let return_offset;

    loop {
        if offset >= pkt.len() {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            return_offset = offset + 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[offset + 1] as usize);
            return_offset = offset + 2;
            let (suffix, _) = read_dns_name(pkt, ptr, depth + 1)?;
            if !suffix.is_empty() {
                labels.push(suffix);
            }
            break;
        } else {
            let l = len as usize;
            offset += 1;
            if offset + l > pkt.len() {
                return None;
            }
            if let Ok(s) = std::str::from_utf8(&pkt[offset..offset + l]) {
                labels.push(s.to_lowercase());
            }
            offset += l;
        }
    }

    Some((labels.join("."), return_offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_a_response() {
        // Minimal DNS response for "api.github.com" -> 140.82.121.6
        let pkt: Vec<u8> = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // Flags: response, noerror
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00, // NS/AR=0
            // Question: 3 api 6 github 3 com 0
            3, b'a', b'p', b'i', 6, b'g', b'i', b't', b'h', b'u', b'b', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, // QTYPE=A
            0x00, 0x01, // QCLASS=IN
            // Answer: pointer to offset 12 (0xC00C)
            0xC0, 0x0C,
            0x00, 0x01, // TYPE=A
            0x00, 0x01, // CLASS=IN
            0x00, 0x00, 0x00, 0x3C, // TTL=60
            0x00, 0x04, // RDLENGTH=4
            140, 82, 121, 6,
        ];
        let hits = parse_dns_response(&pkt);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6)));
        assert_eq!(hits[0].1, "api.github.com");
    }
}
