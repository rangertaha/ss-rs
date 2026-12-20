//! ss's column layout. Every row has one field per enabled column; widths
//! come from the widest field. On a terminal the spare width is spread
//! over the columns; otherwise the output stays compact.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    Left,
    Right,
}

#[derive(Clone, Debug)]
pub struct Column {
    pub header: &'static str,
    pub align: Align,
    /// Printed before the field unless it starts the line.
    pub ldelim: &'static str,
    pub enabled: bool,
}

/// The columns ss prints, in order.
pub fn columns() -> Vec<Column> {
    let c = |header, align, ldelim| Column {
        header,
        align,
        ldelim,
        enabled: true,
    };
    vec![
        c("Netid", Align::Left, ""),
        c("State", Align::Left, " "),
        c("Recv-Q", Align::Left, " "),
        c("Send-Q", Align::Left, " "),
        c("Local Address:", Align::Right, " "),
        c("Port", Align::Left, ""),
        c("Peer Address:", Align::Right, " "),
        c("Port", Align::Left, ""),
        c("Process", Align::Left, ""),
        c("", Align::Left, ""),
    ]
}

pub const COL_NETID: usize = 0;
pub const COL_STATE: usize = 1;
pub const COL_RECVQ: usize = 2;
pub const COL_SENDQ: usize = 3;
pub const COL_PROC: usize = 8;

/// Computes column widths. `screen` is the terminal width, or None when
/// stdout is not a terminal.
pub fn widths(cols: &[Column], rows: &[Vec<String>], screen: Option<usize>) -> Vec<usize> {
    let enabled: Vec<usize> = (0..cols.len()).filter(|&i| cols[i].enabled).collect();
    let mut w = vec![0usize; cols.len()];
    let mut first = true;
    for (k, &i) in enabled.iter().enumerate() {
        let max = rows
            .iter()
            .enumerate()
            // ss never measures the very last field it prints.
            .filter(|(n, _)| !(*n + 1 == rows.len() && k + 1 == enabled.len()))
            .map(|(_, r)| r.get(k).map_or(0, |f| f.len()))
            .max()
            .unwrap_or(0);
        w[i] = if !first && max > 0 {
            max + cols[i].ldelim.len()
        } else {
            max
        };
        if let Some(s) = screen {
            w[i] = w[i].min(s);
        }
        if w[i] > 0 {
            first = false;
        }
    }
    let Some(screen) = screen else {
        return w;
    };
    // Break into screen lines and spread what is left of each over the
    // columns on it, the extra columns going to the last ones.
    let mut len = 0;
    let mut line: Vec<usize> = Vec::new();
    let nonzero: Vec<usize> = enabled.iter().copied().filter(|&i| w[i] > 0).collect();
    for (k, &i) in nonzero.iter().enumerate() {
        line.push(i);
        len += w[i];
        if let Some(&next) = nonzero.get(k + 1)
            && len + w[next] <= screen
        {
            continue;
        }
        let pad = screen.saturating_sub(len);
        let spacing = pad / line.len();
        let mut rem = pad % line.len();
        for &c in line.iter().rev() {
            w[c] += spacing;
            if rem > 0 {
                w[c] += 1;
                rem -= 1;
            }
        }
        line.clear();
        len = 0;
    }
    w
}

/// Renders rows (each with one field per enabled column).
pub fn render(cols: &[Column], rows: &[Vec<String>], screen: Option<usize>) -> String {
    let w = widths(cols, rows, screen);
    let enabled: Vec<usize> = (0..cols.len()).filter(|&i| cols[i].enabled).collect();
    let mut out = String::new();
    // iproute2 7.3 and later don't pad the column just before the extended
    // info (-e, -i, -m, ...) when a row has some.
    let before_ext = enabled.len().checked_sub(2);
    for row in rows {
        let mut started = false;
        let has_ext =
            enabled.len() >= 2 && row.get(enabled.len() - 1).is_some_and(|f| !f.is_empty());
        for (k, &i) in enabled.iter().enumerate() {
            let field = row.get(k).map(String::as_str).unwrap_or("");
            let mut printed = 0;
            if started {
                out.push_str(cols[i].ldelim);
                printed = cols[i].ldelim.len();
            }
            started = true;
            if cols[i].align == Align::Right && w[i] > 0 {
                let s = w[i].saturating_sub(field.len() + printed);
                out.extend(std::iter::repeat_n(' ', s));
                printed += s;
            }
            out.push_str(field);
            printed += field.len();
            if cols[i].align == Align::Left && w[i] > printed && !(has_ext && Some(k) == before_ext)
            {
                out.extend(std::iter::repeat_n(' ', w[i] - printed));
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_cols() -> Vec<Column> {
        let mut c = columns();
        c[COL_NETID].enabled = false;
        c[COL_PROC].enabled = false;
        c
    }

    fn row(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn header(c: &[Column]) -> Vec<String> {
        c.iter()
            .filter(|c| c.enabled)
            .map(|c| c.header.to_string())
            .collect()
    }

    #[test]
    fn compact_layout() {
        let c = tcp_cols();
        let rows = vec![
            header(&c),
            row(&[
                "LISTEN",
                "0",
                "5",
                "127.0.0.1:",
                "38127",
                "0.0.0.0:",
                "*",
                "",
            ]),
            row(&[
                "ESTAB",
                "0",
                "0",
                "127.0.0.1:",
                "48598",
                "127.0.0.1:",
                "38127",
                "",
            ]),
        ];
        assert_eq!(
            render(&c, &rows, None),
            "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port \n\
             LISTEN 0      5          127.0.0.1:38127      0.0.0.0:*    \n\
             ESTAB  0      0          127.0.0.1:48598    127.0.0.1:38127\n"
        );
    }

    #[test]
    fn terminal_layout() {
        let mut c = tcp_cols();
        c[COL_STATE].enabled = true;
        let rows = vec![
            header(&c),
            row(&[
                "ESTAB",
                "0",
                "0",
                "127.0.0.1:",
                "48598",
                "127.0.0.1:",
                "38127",
                "",
            ]),
        ];
        let out = render(&c, &rows, Some(60));
        assert_eq!(
            out,
            "State Recv-Q Send-Q Local Address:Port   Peer Address:Port  \n\
             ESTAB 0      0          127.0.0.1:48598     127.0.0.1:38127 \n"
        );
        let wide = render(&c, &rows, Some(100));
        assert!(wide.starts_with("State       Recv-Q       Send-Q             Local"));
        assert_eq!(wide.lines().next().unwrap().len(), 100);
    }

    #[test]
    fn wrapping_columns() {
        let mut c = tcp_cols();
        c[COL_PROC].enabled = true;
        let rows = vec![
            header(&c),
            row(&[
                "ESTAB",
                "0",
                "0",
                "127.0.0.1:",
                "38127",
                "127.0.0.1:",
                "48598",
                " users:((\"python3\",pid=1337620,fd=5))",
                "",
            ]),
        ];
        let out = render(&c, &rows, Some(60));
        let first = out.lines().next().unwrap();
        assert!(first.ends_with(
            "Peer Address:Port  Process                                                     "
        ));
    }
}
