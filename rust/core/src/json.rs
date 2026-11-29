//! JSON writer that reproduces System.Text.Json's default output
//! (`JavaScriptEncoder.Default`, compact). The telemetry hash chain is
//! computed over this exact text, so it must match byte for byte.

use crate::time::Timestamp;

/// Writes `value` as a JSON string literal (with quotes).
pub fn escape_into(value: &str, out: &mut String) {
    out.push('"');
    for c in value.chars() {
        let code = c as u32;
        let allowed = (0x20..=0x7E).contains(&code) && !matches!(c, '"' | '&' | '\'' | '+' | '<' | '>' | '\\' | '`');
        if allowed {
            out.push(c);
            continue;
        }
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{:04X}", unit));
                }
            }
        }
    }
    out.push('"');
}

pub fn string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    escape_into(value, &mut out);
    out
}

pub fn opt_string(value: Option<&str>) -> String {
    value.map(string).unwrap_or_else(|| "null".to_string())
}

pub fn string_array(values: Option<&[String]>) -> String {
    match values {
        None => "null".to_string(),
        Some(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                escape_into(item, &mut out);
            }
            out.push(']');
            out
        }
    }
}

pub fn timestamp(value: Timestamp) -> String {
    string(&value.to_stj())
}

pub fn i64(value: i64) -> String {
    value.to_string()
}

pub fn bool(value: bool) -> String {
    if value { "true" } else { "false" }.to_string()
}

/// `double` as System.Text.Json writes it: shortest round-trip digits,
/// fixed notation for decimal exponents -4..=16, otherwise `d.dddE±XX`.
pub fn f64(value: f64) -> String {
    if value == 0.0 {
        return if value.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    if !value.is_finite() {
        // System.Text.Json refuses NaN/Infinity; telemetry never produces them.
        return "0".into();
    }
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(value.abs());
    let (mantissa, exponent) = match text.find('e') {
        Some(i) => (&text[..i], text[i + 1..].parse::<i32>().unwrap_or(0)),
        None => (text, 0),
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(i) => (&mantissa[..i], &mantissa[i + 1..]),
        None => (mantissa, ""),
    };
    let mut digits: String = format!("{int_part}{frac_part}");
    let mut point = int_part.len() as i32 + exponent;
    let leading = digits.len() - digits.trim_start_matches('0').len();
    digits.drain(..leading);
    point -= leading as i32;
    let kept = digits.trim_end_matches('0').len();
    digits.truncate(kept);
    if digits.is_empty() {
        return "0".into();
    }

    let e = point - 1;
    let mut out = String::new();
    if value < 0.0 {
        out.push('-');
    }
    if e < -4 || e >= 17 {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('E');
        out.push(if e < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", e.abs()));
    } else if point > 0 {
        let p = point as usize;
        if digits.len() <= p {
            out.push_str(&digits);
            out.push_str(&"0".repeat(p - digits.len()));
        } else {
            out.push_str(&digits[..p]);
            out.push('.');
            out.push_str(&digits[p..]);
        }
    } else {
        out.push_str("0.");
        out.push_str(&"0".repeat((-point) as usize));
        out.push_str(&digits);
    }
    out
}

/// .NET custom format `"0.00"` (and other fixed decimals): the value is first
/// reduced to 15 significant digits, then rounded half away from zero.
pub fn fixed(value: f64, decimals: usize) -> String {
    if !value.is_finite() {
        return if value.is_nan() { "NaN".into() } else if value > 0.0 { "∞".into() } else { "-∞".into() };
    }
    let negative = value < 0.0;
    let abs = value.abs();
    let (mut int_digits, mut frac_digits): (Vec<u8>, Vec<u8>) = if abs == 0.0 {
        (vec![b'0'], Vec::new())
    } else {
        let sci = format!("{:.14e}", abs);
        let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
        let exp: i32 = exp.parse().unwrap_or(0);
        let digits: Vec<u8> = mantissa.bytes().filter(|b| b.is_ascii_digit()).collect();
        let point = exp + 1;
        if point > 0 {
            let p = point as usize;
            if p >= digits.len() {
                let mut int = digits.clone();
                int.extend(std::iter::repeat(b'0').take(p - digits.len()));
                (int, Vec::new())
            } else {
                (digits[..p].to_vec(), digits[p..].to_vec())
            }
        } else {
            let mut frac: Vec<u8> = std::iter::repeat(b'0').take((-point) as usize).collect();
            frac.extend_from_slice(&digits);
            (vec![b'0'], frac)
        }
    };

    let round_up = frac_digits.get(decimals).map_or(false, |d| *d >= b'5');
    frac_digits.truncate(decimals);
    while frac_digits.len() < decimals {
        frac_digits.push(b'0');
    }
    if round_up {
        let mut carry = true;
        for d in frac_digits.iter_mut().rev() {
            if *d == b'9' {
                *d = b'0';
            } else {
                *d += 1;
                carry = false;
                break;
            }
        }
        if carry {
            for d in int_digits.iter_mut().rev() {
                if *d == b'9' {
                    *d = b'0';
                } else {
                    *d += 1;
                    carry = false;
                    break;
                }
            }
            if carry {
                int_digits.insert(0, b'1');
            }
        }
    }

    let nonzero = int_digits.iter().chain(frac_digits.iter()).any(|d| *d != b'0');
    let mut out = String::new();
    if negative && nonzero {
        out.push('-');
    }
    out.push_str(std::str::from_utf8(&int_digits).unwrap_or("0"));
    if decimals > 0 {
        out.push('.');
        out.push_str(std::str::from_utf8(&frac_digits).unwrap_or(""));
    }
    out
}

/// Compact JSON object builder that keeps property order.
#[derive(Default)]
pub struct Object {
    buffer: String,
}

impl Object {
    pub fn new() -> Self {
        Self { buffer: String::from("{") }
    }

    /// Adds a property whose value is an already-encoded JSON token.
    pub fn raw(mut self, key: &str, token: &str) -> Self {
        if self.buffer.len() > 1 {
            self.buffer.push(',');
        }
        escape_into(key, &mut self.buffer);
        self.buffer.push(':');
        self.buffer.push_str(token);
        self
    }

    pub fn finish(mut self) -> String {
        self.buffer.push('}');
        self.buffer
    }
}
