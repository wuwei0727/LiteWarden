use windows::Win32::Foundation::RECT;

#[derive(Clone)]
pub(super) struct Layout {
    field: RECT,
    content: Option<RECT>,
    anchor: RECT,
    controls: Vec<RECT>,
}

fn intersects(a: RECT, b: RECT) -> bool {
    a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom
}

fn union(a: RECT, b: RECT) -> RECT {
    RECT {
        left: a.left.min(b.left),
        right: a.right.max(b.right),
        top: a.top.min(b.top),
        bottom: a.bottom.max(b.bottom),
    }
}

fn intersection(a: RECT, b: RECT) -> RECT {
    RECT {
        left: a.left.max(b.left),
        right: a.right.min(b.right),
        top: a.top.max(b.top),
        bottom: a.bottom.min(b.bottom),
    }
}

impl Layout {
    // 与上次实际布局比较，避免逐帧平移时小偏差不断累积。
    pub fn needs_reposition(&self, rect: RECT) -> bool {
        self.field.left.abs_diff(rect.left) > 3
            || self.field.right.abs_diff(rect.right) > 3
            || self.field.top.abs_diff(rect.top) > 3
            || self.field.bottom.abs_diff(rect.bottom) > 3
    }

    // 只将紧挨输入框的同行控件（例如密码显隐按钮）计入定位边界。
    pub fn new(field: RECT, content: Option<RECT>, mut controls: Vec<RECT>) -> Self {
        controls.retain(|c| {
            c.left < c.right && c.top < c.bottom && content.is_none_or(|v| intersects(*c, v))
        });
        let h = field.bottom - field.top;
        let mut anchor = field;
        for &c in &controls {
            if c.top < field.bottom
                && c.bottom > field.top
                && c.bottom - c.top <= 2 * h
                && c.left <= field.right + h / 2
                && c.right >= field.left - h / 2
                && c.right - c.left <= field.right - field.left
            {
                anchor = union(anchor, c);
            }
        }
        Self {
            field,
            content,
            anchor,
            controls,
        }
    }

    pub fn for_field(&self, field: RECT) -> Option<Self> {
        self.controls
            .contains(&field)
            .then(|| Self::new(field, self.content, self.controls.clone()))
    }

    pub fn width(&self) -> i32 {
        self.anchor.right - self.anchor.left
    }

    // 独立登录小窗两侧没有页内空位时，使用当前显示器工作区。
    fn desktop_side(&self, work: RECT, width: i32, height: i32, gap: i32) -> Option<RECT> {
        if height > work.bottom - work.top {
            return None;
        }
        [self.anchor.right + gap, self.anchor.left - gap - width]
            .into_iter()
            .filter(|&x| x >= work.left && x + width <= work.right)
            .filter_map(|x| self.vacant(work, x, width, height, gap))
            .find(|r| r.top <= self.field.bottom + gap && r.bottom >= self.field.top - gap)
    }

    // 展开尺寸由账号行数和屏幕工作区决定。网页控件只影响位置。
    pub fn grow(
        &self,
        work: RECT,
        previous: RECT,
        width: i32,
        height: i32,
        gap: i32,
    ) -> Option<RECT> {
        let width = width.min(work.right - work.left);
        let height = height.min(work.bottom - work.top);
        if width <= 0 || height <= 0 {
            return None;
        }
        // 锁定收起时靠近输入框的那条边。屏幕边缘只限制宽度，不换侧。
        let (x, width) = if previous.right <= self.field.left {
            let width = width.min(previous.right - work.left);
            (previous.right - width, width)
        } else if previous.left >= self.field.right {
            (previous.left, width.min(work.right - previous.left))
        } else {
            // 原浮窗在输入框上方或下方。
            let x = previous.left.clamp(work.left, work.right - width);
            return self
                .vacant(work, x, width, height, gap)
                .filter(|r| self.near(*r, gap))
                .or_else(|| self.desktop_side(work, width, height, gap))
                .or_else(|| self.adjacent(work, x, width, height, gap));
        };
        if width <= 0 || x < work.left || x + width > work.right {
            return None;
        }
        let page = self.content.map_or(work, |c| intersection(work, c));
        for area in [page, work] {
            if area.bottom - area.top < height || x < area.left || x + width > area.right {
                continue;
            }
            if let Some(r) = self.vacant(area, x, width, height, gap)
                && r.top <= self.field.bottom + gap
                && r.bottom >= self.field.top - gap
            {
                return Some(r);
            }
        }
        // 同侧没有完整空位时允许临时遮住旁侧内容。
        let y = previous.top.clamp(work.top, work.bottom - height);
        Some(RECT {
            left: x,
            right: x + width,
            top: y,
            bottom: y + height,
        })
    }

    pub fn avoid(&mut self, controls: impl IntoIterator<Item = RECT>) {
        self.controls.extend(
            controls
                .into_iter()
                .filter(|c| c.left < c.right && c.top < c.bottom),
        );
    }

    // 尝试在当前列找最贴近输入框顶部的空位；只需检查控件的上下边缘。
    fn vacant(&self, area: RECT, x: i32, width: i32, height: i32, gap: i32) -> Option<RECT> {
        let start = self.field.top.clamp(area.top, area.bottom - height);
        let mut above = start;
        let mut below = start;
        let mut blocked: Vec<_> = self
            .controls
            .iter()
            .chain([&self.field])
            .filter(|c| c.left < x + width && c.right > x)
            .map(|c| (c.top - gap - height, c.bottom + gap))
            .collect();
        blocked.sort_unstable();
        for &(a, b) in &blocked {
            if a < below && below < b {
                below = b
            }
        }
        for &(a, b) in blocked.iter().rev() {
            if a < above && above < b {
                above = a
            }
        }
        let y = [above, below]
            .into_iter()
            .filter(|&y| y >= area.top && y + height <= area.bottom)
            .min_by_key(|y| y.abs_diff(start))?;
        Some(RECT {
            left: x,
            right: x + width,
            top: y,
            bottom: y + height,
        })
    }

    fn near(&self, r: RECT, gap: i32) -> bool {
        r.top <= self.field.bottom + gap && r.bottom >= self.field.top - gap
    }

    // 紧贴上下边缘，优先少遮挡其他控件。不要为了避让背景跑到页面底部。
    fn adjacent(&self, area: RECT, x: i32, width: i32, height: i32, gap: i32) -> Option<RECT> {
        [self.field.top - gap - height, self.field.bottom + gap]
            .into_iter()
            .filter(|&y| y >= area.top && y + height <= area.bottom)
            .map(|y| RECT { left: x, top: y, right: x + width, bottom: y + height })
            .min_by_key(|r| self.controls.iter().filter(|&&c| intersects(*r, c)).count())
    }

    pub fn position(
        &self,
        work: RECT,
        width: i32,
        height: i32,
        gap: i32,
        min_width: i32,
    ) -> Option<RECT> {
        let area = self
            .content
            .map(|c| intersection(work, c))
            .filter(|c| {
                intersects(*c, self.field)
                    && c.right - c.left >= min_width
                    && c.bottom - c.top >= height
            })
            .unwrap_or(work);
        if area.bottom - area.top < height || area.right - area.left < min_width {
            return None;
        }
        let width = width.min(area.right - area.left);
        let right = (self.anchor.right + gap).max(area.left);
        let left = (self.anchor.left - gap).min(area.right);
        let at = |x, w| self.vacant(area, x, w, height, gap);
        let rw = width.min(area.right - right);
        let lw = width.min(left - area.left);
        if rw < min_width
            && lw < min_width
            && area != work
            && let Some(side) = self.desktop_side(work, width, height, gap)
        {
            return Some(side);
        }
        let sides = [(right, rw), (left - lw, lw)];
        for (x, w) in sides {
            if w >= min_width && let Some(r) = at(x, w).filter(|r| self.near(*r, gap)) {
                return Some(r);
            }
        }
        let x = self.field.left.clamp(area.left, area.right - width);
        let end = (self.field.right - width).clamp(area.left, area.right - width);
        for edge in [x, end] {
            if let Some(r) = at(edge, width).filter(|r| self.near(*r, gap)) {
                return Some(r);
            }
        }
        // 四周均有障碍时允许遮盖旁侧内容，但不遮挡当前输入框。
        if let Some((x, w)) = sides.into_iter().find(|&(_, w)| w >= min_width) {
            let y = self.field.top.clamp(area.top, area.bottom - height);
            return Some(RECT { left: x, top: y, right: x + w, bottom: y + height });
        }
        self.adjacent(area, x, width, height, gap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(left: i32, top: i32, w: i32, h: i32) -> RECT {
        RECT {
            left,
            top,
            right: left + w,
            bottom: top + h,
        }
    }

    #[test]
    fn cached_layout_tracks_three_fields_and_rejects_moved_controls() {
        let fields = [
            rect(20, 30, 300, 40),
            rect(20, 90, 300, 40),
            rect(20, 150, 300, 40),
        ];
        let layout = Layout::new(fields[0], None, fields.to_vec());
        for field in fields {
            assert_eq!(layout.for_field(field).unwrap().anchor, field);
        }
        assert!(layout.for_field(rect(20, 160, 300, 40)).is_none());
    }

    #[test]
    fn background_controls_cannot_push_password_suggestions_to_page_bottom() {
        let work = rect(0, 0, 1800, 1500);
        let field = rect(796, 689, 646, 60);
        let background = rect(0, 0, 1800, 1260);
        let layout = Layout::new(field, Some(work), vec![field, background]);
        assert_eq!(layout.position(work, 460, 200, 12, 336), Some(rect(1454, 689, 346, 200)));
    }

    #[test]
    fn crowded_narrow_form_keeps_both_sizes_by_the_field() {
        let work = rect(0, 0, 420, 1100);
        let field = rect(24, 490, 372, 48);
        let layout = Layout::new(field, Some(work), vec![rect(0, 0, 420, 850)]);
        let compact = layout.position(work, 320, 120, 8, 224).unwrap();
        assert_eq!(compact.bottom, field.top - 8);
        let expanded = layout.grow(work, compact, 320, 400, 8).unwrap();
        assert_eq!(expanded.bottom, field.top - 8);
    }

    #[test]
    fn narrow_sign_in_window_uses_desktop_space_for_both_sizes() {
        let work = rect(0, 0, 1918, 1010);
        let page = rect(582, 210, 568, 742);
        let field = rect(608, 492, 518, 60);
        let controls = vec![
            rect(608, 320, 180, 42),
            rect(608, 570, 100, 20),
            rect(608, 635, 250, 30),
            rect(608, 708, 130, 44),
            rect(1040, 708, 86, 44),
            rect(608, 891, 140, 30),
        ];
        let layout = Layout::new(field, Some(page), controls);
        let compact = layout.position(work, 344, 96, 9, 240).unwrap();
        assert_eq!(compact, rect(1135, 492, 344, 96));
        for previous in [compact, rect(608, 765, 344, 96)] {
            let expanded = layout.grow(work, previous, 344, 530, 9).unwrap();
            assert_eq!(expanded, rect(1135, 480, 344, 530));
        }
    }

    #[test]
    fn split_login_page_stays_next_to_field_at_both_window_sizes() {
        let field = rect(580, 330, 340, 48);
        for (width, x) in [(1100, 252), (1800, 928)] {
            let area = rect(0, 0, width, 900);
            let layout = Layout::new(field, Some(area), vec![field]);
            let compact = layout.position(area, 320, 100, 8, 224).unwrap();
            assert_eq!(compact, rect(x, 330, 320, 100));
            assert_eq!(
                layout.grow(area, compact, 320, 450, 8),
                Some(rect(x, 330, 320, 450))
            );
        }
    }

    #[test]
    fn expansion_keeps_size_across_browser_sizes_and_obstacles() {
        let work = rect(0, 0, 1600, 1000);
        let field = rect(500, 420, 320, 40);
        let button = rect(200, 560, 180, 40);
        for page in [rect(0, 200, 960, 400), work] {
            let layout = Layout::new(field, Some(page), vec![button]);
            let compact = layout.position(work, 320, 88, 8, 224).unwrap();
            let expanded = layout.grow(work, compact, 320, 500, 8).unwrap();
            assert_eq!(expanded.right - expanded.left, 320);
            assert_eq!(expanded.bottom - expanded.top, 500);
            assert!(!intersects(expanded, button));
            assert!(!intersects(expanded, field));
        }
    }

    #[test]
    fn expansion_and_frame_correction_stay_on_clicked_side_even_if_opposite_is_clear() {
        let work = rect(0, 0, 1200, 800);
        let field = rect(440, 320, 320, 40);
        for (x, expected) in [(168, 112), (768, 768)] {
            let compact = rect(x, 320, 264, 88);
            let layout = Layout::new(field, Some(work), vec![rect(x, 430, 264, 30)]);
            let expanded = layout.grow(work, compact, 320, 500, 8).unwrap();
            assert_eq!(expanded, rect(expected, 300, 320, 500));
            let corrected = layout.grow(work, expanded, 320, 502, 8).unwrap();
            assert_eq!(corrected, rect(expected, 298, 320, 502));
        }
    }

    #[test]
    fn expansion_narrows_at_screen_edge_without_switching_sides() {
        let work = rect(0, 0, 1200, 800);
        for (field_x, x) in [(248, 0), (632, 960)] {
            let field = rect(field_x, 320, 320, 40);
            let layout = Layout::new(field, Some(work), vec![]);
            assert_eq!(
                layout.grow(work, rect(x, 320, 240, 88), 320, 500, 8),
                Some(rect(x, 300, 240, 500))
            );
        }
    }

    #[test]
    fn links_on_both_sides_do_not_cut_off_account_rows() {
        let work = rect(0, 0, 1200, 800);
        let field = rect(400, 320, 320, 40);
        let layout = Layout::new(field, Some(work), vec![rect(0, 430, 1200, 30)]);
        let compact = rect(728, 320, 264, 88);
        assert_eq!(
            layout.grow(work, compact, 320, 500, 8),
            Some(rect(728, 300, 320, 500))
        );
    }

    #[test]
    fn expansion_shows_the_same_rows_near_the_bottom_of_the_page() {
        let area = rect(0, 80, 1200, 600);
        for y in [120, 420, 580] {
            let field = rect(100, y, 400, 40);
            let layout = Layout::new(field, Some(area), vec![field]);
            let compact = layout.position(area, 320, 88, 8, 224).unwrap();
            assert_eq!(
                layout.grow(area, compact, 320, 386, 8),
                Some(rect(508, y.min(294), 320, 386))
            );
        }
    }

    #[test]
    fn split_password_row_respects_inline_button() {
        for scale in [1, 2] {
            let r = |x, y, w, h| rect(x * scale, y * scale, w * scale, h * scale);
            let controls = vec![
                r(97, 75, 224, 48),
                r(97, 139, 156, 48),
                r(265, 151, 56, 24),
                r(53, 215, 280, 32),
            ];
            for &field in &controls[..2] {
                let layout = Layout::new(field, None, controls.clone());
                let popup = layout
                    .position(
                        r(0, 0, 1000, 800),
                        280 * scale,
                        92 * scale,
                        16 * scale,
                        224 * scale,
                    )
                    .unwrap();
                assert_eq!(popup.left, 337 * scale);
                assert_eq!(popup.top, field.top);
            }
        }
    }

    #[test]
    fn inline_action_is_included_and_other_controls_are_avoided() {
        let field = rect(180, 250, 300, 40);
        let toggle = rect(480, 250, 35, 40);
        let obstruction = rect(560, 240, 170, 40);
        let layout = Layout::new(field, None, vec![toggle, obstruction]);
        let popup = layout
            .position(rect(0, 0, 1200, 700), 320, 92, 16, 224)
            .unwrap();
        assert_eq!(popup.left, 531);
        assert_eq!(popup.top, 296);
        assert!(!intersects(popup, obstruction));
    }

    #[test]
    fn outer_controls_block_side_without_pushing_popup_to_screen_edge() {
        let work = rect(0, 0, 1440, 900);
        let field = rect(160, 210, 320, 48);
        let mut layout = Layout::new(field, Some(work), vec![field]);
        let outer = rect(560, 0, 90, 900);
        layout.avoid([outer]);
        let popup = layout.position(work, 320, 92, 16, 224).unwrap();
        assert_eq!(popup.left, field.left);
        assert!(!intersects(popup, outer));
    }

    #[test]
    fn no_form_uses_field_edge_and_respects_negative_coordinates_and_taskbar() {
        let content = rect(-1540, 80, 1260, 850);
        let field = rect(-1180, 775, 360, 40);
        let layout = Layout::new(field, Some(content), vec![field]);
        assert_eq!(
            layout.position(rect(-1600, 0, 1600, 860), 320, 100, 16, 224),
            Some(rect(-804, 760, 320, 100))
        );
    }

    #[test]
    fn shrinks_on_right_before_trying_left_or_vertical_gaps() {
        let field = rect(500, 220, 320, 40);
        let layout = Layout::new(field, None, vec![]);
        assert_eq!(
            layout.position(rect(0, 0, 1080, 900), 320, 92, 16, 224),
            Some(rect(836, 220, 244, 92))
        );
        assert_eq!(
            layout.position(rect(0, 0, 960, 900), 320, 92, 16, 224),
            Some(rect(164, 220, 320, 92))
        );
        let field = rect(30, 260, 320, 40);
        let button = rect(30, 325, 320, 40);
        let layout = Layout::new(field, None, vec![field, button]);
        assert_eq!(
            layout.position(rect(0, 0, 400, 600), 320, 92, 16, 224),
            Some(rect(30, 152, 320, 92))
        );
        assert_eq!(
            layout.position(rect(0, 200, 400, 200), 320, 92, 16, 224),
            None
        );
    }
}
