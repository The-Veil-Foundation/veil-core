use base64::{Engine, engine::general_purpose::STANDARD};

const MAX_SIDE: usize = 8192;
const MAX_MARKS: usize = 12;

pub fn read(w: usize, h: usize, gray: &str) -> Option<String> {
    if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE {
        return None;
    }
    let data = STANDARD.decode(gray).ok().filter(|d| d.len() == w * h)?;
    [0u8, 255].into_iter().find_map(|flip| {
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| data[y * w + x] ^ flip);
        img.detect_grids().into_iter().find_map(|g| g.decode().ok()).map(|(_, text)| text).or_else(|| {
            let page = Page { w, h, data: &data, flip };
            [128u8, 80, 176].into_iter().find_map(|level| page.rounded(level))
        })
    })
}

struct Page<'a> {
    w: usize,
    h: usize,
    data: &'a [u8],
    flip: u8,
}

struct Mark {
    x: f32,
    y: f32,
    unit: f32,
    hits: f32,
}

impl Page<'_> {
    fn at(&self, x: usize, y: usize) -> u8 {
        self.data[y * self.w + x] ^ self.flip
    }

    fn rounded(&self, level: u8) -> Option<String> {
        let marks = self.marks(level);
        for a in 0..marks.len() {
            for b in 0..marks.len() {
                for c in 0..marks.len() {
                    if a != b
                        && b != c
                        && a != c
                        && let Some(text) = self.decode(&marks[a], &marks[b], &marks[c], level)
                    {
                        return Some(text);
                    }
                }
            }
        }
        None
    }

    fn marks(&self, level: u8) -> Vec<Mark> {
        let mut out: Vec<Mark> = Vec::new();
        for y in 0..self.h {
            finder_runs(self.w, |x| self.at(x, y) < level, |x, unit| {
                let cx = x as usize;
                let reach = (unit * 6.0) as usize + 1;
                let top = y.saturating_sub(reach);
                let len = (y + reach + 1).min(self.h) - top;
                let mut cross = None;
                finder_runs(len, |i| self.at(cx, top + i) < level, |i, u| {
                    if (i + top as f32 - y as f32).abs() < unit && (u / unit - 1.0).abs() < 0.4 {
                        cross = Some((i + top as f32, (u + unit) / 2.0));
                    }
                });
                let Some((cy, unit)) = cross else { return };
                match out.iter_mut().find(|m| (m.x - x).abs() < m.unit * 2.0 && (m.y - cy).abs() < m.unit * 2.0) {
                    Some(m) => {
                        let n = m.hits + 1.0;
                        (m.x, m.y, m.unit) = (m.x + (x - m.x) / n, m.y + (cy - m.y) / n, m.unit + (unit - m.unit) / n);
                        m.hits = n;
                    }
                    None => out.push(Mark { x, y: cy, unit, hits: 1.0 }),
                }
            });
        }
        out.sort_by(|a, b| b.hits.total_cmp(&a.hits));
        out.truncate(MAX_MARKS);
        out
    }

    fn decode(&self, tl: &Mark, tr: &Mark, bl: &Mark, level: u8) -> Option<String> {
        let (ux, uy, vx, vy) = (tr.x - tl.x, tr.y - tl.y, bl.x - tl.x, bl.y - tl.y);
        let (u, v) = (ux.hypot(uy), vx.hypot(vy));
        let same = |a: f32, b: f32| (a - b).abs() <= 0.12 * a.max(b);
        if !same(u, v) || (ux * vx + uy * vy).abs() > 0.12 * u * v || ux * vy - uy * vx <= 0.0 {
            return None;
        }
        let units = (tl.unit + tr.unit + bl.unit) / 3.0 * (ux.abs().max(uy.abs()) / u);
        let near = ((((u + v) / 2.0 / units) - 10.0) / 4.0).round() as i32;
        [0, -1, 1, -2, 2].into_iter().map(|d| near + d).filter(|version| (1..=40).contains(version)).find_map(|version| {
            let n = version as usize * 4 + 17;
            let span = (n - 7) as f32;
            let grid = rqrr::SimpleGrid::from_func(n, |col, row| {
                let (i, j) = ((col as f32 - 3.0) / span, (row as f32 - 3.0) / span);
                let (x, y) = (tl.x + ux * i + vx * j, tl.y + uy * i + vy * j);
                x >= 0.0 && y >= 0.0 && (x as usize) < self.w && (y as usize) < self.h && self.at(x as usize, y as usize) < level
            });
            rqrr::Grid::new(grid).decode().ok().map(|(_, text)| text)
        })
    }
}

fn finder_runs(len: usize, dark: impl Fn(usize) -> bool, mut found: impl FnMut(f32, f32)) {
    let mut runs = [0usize; 5];
    let mut start = 0;
    let mut on = false;
    for i in 0..=len {
        let now = i < len && dark(i);
        if now == on && i < len {
            continue;
        }
        runs.rotate_left(1);
        runs[4] = i - start;
        if on && runs[0] > 0 {
            let total = runs.iter().sum::<usize>() as f32;
            let unit = total / 7.0;
            let fits = |r: usize, want: f32| (r as f32 - want * unit).abs() <= (0.45 + 0.2 * want) * unit.max(1.5);
            if total >= 7.0 && fits(runs[0], 1.0) && fits(runs[1], 1.0) && fits(runs[2], 3.0) && fits(runs[3], 1.0) && fits(runs[4], 1.0) {
                found(i as f32 - total / 2.0, unit);
            }
        }
        start = i;
        on = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draw(cut: bool, turn: f32, unit: f32) -> Option<String> {
        let rows: Vec<&str> = include_str!("qr_test.txt").lines().collect();
        let n = rows.len() as f32;
        let side = 480usize;
        let (sin, cos) = turn.to_radians().sin_cos();
        let mut gray = vec![230u8; side * side];
        for (i, p) in gray.iter_mut().enumerate() {
            let (dx, dy) = ((i % side) as f32 - 240.0, (i / side) as f32 - 240.0);
            let (x, y) = ((dx * cos + dy * sin) / unit + n / 2.0, (dy * cos - dx * sin) / unit + n / 2.0);
            if x < 0.0 || y < 0.0 || x >= n || y >= n || rows[y as usize].as_bytes()[x as usize] != b'#' {
                continue;
            }
            let from = |v: f32| if v > n - 7.0 { n - v } else { v };
            let (ex, ey) = (from(x), from(y));
            let corner = (x < 7.0 || y < 7.0) && ex < 2.6 && ey < 2.6 && (2.6 - ex).hypot(2.6 - ey) > 2.6;
            let dot = (x.fract() - 0.5).hypot(y.fract() - 0.5) > 0.45;
            let finder = (x < 7.0 && y < 7.0) || (x > n - 7.0 && y < 7.0) || (x < 7.0 && y > n - 7.0);
            if !(cut && (corner || dot && !finder)) {
                *p = 20;
            }
        }
        read(side, side, &STANDARD.encode(gray))
    }

    #[test]
    fn plain_and_rounded_codes_are_read() {
        for (cut, turn, unit) in [(false, 0.0, 6.0), (true, 0.0, 6.0), (true, 0.0, 5.3), (true, 90.0, 6.0), (true, 12.0, 6.0)] {
            assert_eq!(draw(cut, turn, unit).as_deref(), Some("https://sub.example.com/abc?x=1"), "{cut} {turn} {unit}");
        }
    }

    #[test]
    fn noise_is_not_a_code() {
        let mut v = 7u32;
        let gray: Vec<u8> = (0..300 * 300).map(|_| { v = v.wrapping_mul(1664525).wrapping_add(1013904223); (v >> 24) as u8 }).collect();
        assert_eq!(read(300, 300, &STANDARD.encode(gray)), None);
    }
}
