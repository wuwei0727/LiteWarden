use windows::Win32::Foundation::RECT;

pub(super) struct Layout {
    field: RECT,
    content: Option<RECT>,
    form: Option<RECT>,
    controls: Vec<RECT>,
}

fn intersects(a: RECT, b: RECT) -> bool {
    a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom
}

fn contains(a: RECT, b: RECT) -> bool {
    a.left <= b.left && b.right <= a.right && a.top <= b.top && b.bottom <= a.bottom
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
    // 从近到远查找同时包住多行控件的父容器。浏览器可能省略没有语义的分组。
    pub fn new(
        field: RECT,
        content: Option<RECT>,
        parents: &[(RECT, bool)],
        mut controls: Vec<RECT>,
    ) -> Self {
        controls.retain(|c| {
            c.left < c.right && c.top < c.bottom && content.is_none_or(|v| intersects(*c, v))
        });
        let w = field.right - field.left;
        let h = field.bottom - field.top;
        let aligned = |c: RECT| {
            let overlap = c.right.min(field.right) - c.left.max(field.left);
            overlap >= w / 2
                && c.right - c.left <= 2 * w
                && c.bottom - c.top <= 2 * h
                && (c.top - field.top).abs() <= 5 * h
        };
        let in_column = |c: RECT| aligned(c) && (c.top >= field.bottom || c.bottom <= field.top);
        let eligible = |p| contains(p, field) && !content.is_some_and(|v| contains(p, v));
        let semantic = parents.iter().find(|&&(p, is_form)| is_form && eligible(p));
        let container = semantic
            .or_else(|| {
                parents.iter().find(|&&(p, _)| {
                    eligible(p)
                        && p.right - p.left <= 3 * w
                        && p.bottom - p.top <= 16 * h
                        && controls.iter().any(|&c| in_column(c) && contains(p, c))
                })
            })
            .map(|&(p, _)| p);
        let form = container.or_else(|| {
            let mut bounds = field;
            for &c in &controls {
                let inline = c.top < field.bottom
                    && c.bottom > field.top
                    && c.bottom - c.top <= 2 * h
                    && c.left <= field.right + h
                    && c.right >= field.left - h
                    && c.right - c.left <= w;
                if aligned(c) || inline {
                    bounds = union(bounds, c);
                }
            }
            (bounds != field).then_some(bounds)
        });
        Self {
            field,
            content,
            form,
            controls,
        }
    }

    pub fn width(&self) -> i32 {
        let r = self.form.unwrap_or(self.field);
        r.right - r.left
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
        let anchor = self.form.unwrap_or(self.field);
        let right = (anchor.right + gap).max(area.left);
        let left = (anchor.left - gap).min(area.right);
        let at = |x, w| self.vacant(area, x, w, height, gap);
        let edge = area.right - width;
        // 缺少结构信息时贴浏览器内容区右侧，不猜测表单宽度。
        if self.form.is_none()
            && edge >= right
            && let Some(r) = at(edge, width)
        {
            return Some(r);
        }
        if area.right - right >= min_width {
            let w = width.min(area.right - right);
            if let Some(r) = at(right, w) {
                return Some(r);
            }
            if edge > right
                && let Some(r) = at(edge, width)
            {
                return Some(r);
            }
        }
        if left - area.left >= min_width {
            let w = width.min(left - area.left);
            if let Some(r) = at(left - w, w) {
                return Some(r);
            }
        }
        let x = anchor.left.clamp(area.left, edge);
        at(x, width)
            .or_else(|| at(edge, width))
            .or_else(|| at(area.left, width))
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
    fn container_has_priority_and_keeps_one_column_for_either_field() {
        let work = rect(0, 0, 1600, 900);
        let form = rect(240, 100, 480, 420);
        let group = rect(270, 140, 400, 200);
        let user = rect(280, 155, 374, 40);
        let password = rect(280, 245, 208, 40);
        let button = rect(270, 370, 400, 48);
        for field in [user, password] {
            let layout = Layout::new(
                field,
                Some(work),
                &[(group, false), (form, true)],
                vec![user, password, button],
            );
            let placed = layout.position(work, 320, 92, 16, 224).unwrap();
            assert_eq!(placed, rect(736, field.top, 320, 92));
            let layout = Layout::new(
                field,
                Some(work),
                &[(group, false)],
                vec![user, password, button],
            );
            assert_eq!(layout.form, Some(group));
        }
    }

    #[test]
    fn flattened_form_with_split_password_row_uses_shared_right_edge() {
        for scale in [1, 2] {
            let r = |x, y, w, h| rect(x * scale, y * scale, w * scale, h * scale);
            let controls = vec![
                r(97, 75, 224, 48),
                r(97, 139, 156, 48),
                r(265, 151, 56, 24),
                r(53, 215, 280, 32),
            ];
            for &field in &controls[..2] {
                let layout = Layout::new(field, None, &[], controls.clone());
                let popup = layout
                    .position(
                        r(0, 0, 1000, 800),
                        280 * scale,
                        92 * scale,
                        16 * scale,
                        224 * scale,
                    )
                    .unwrap();
                assert_eq!(popup.left, 349 * scale);
                assert_eq!(popup.top, field.top);
            }
        }
    }

    #[test]
    fn inline_action_is_included_and_other_controls_are_avoided() {
        let field = rect(180, 250, 300, 40);
        let toggle = rect(480, 250, 35, 40);
        let obstruction = rect(560, 240, 170, 40);
        let layout = Layout::new(field, None, &[], vec![toggle, obstruction]);
        let popup = layout
            .position(rect(0, 0, 1200, 700), 320, 92, 16, 224)
            .unwrap();
        assert_eq!(popup.left, 531);
        assert_eq!(popup.top, 296);
        assert!(!intersects(popup, obstruction));
    }

    #[test]
    fn outer_controls_block_placement_without_changing_inner_form_bounds() {
        let work = rect(0, 0, 1440, 900);
        let field = rect(160, 210, 320, 48);
        let form = rect(120, 140, 400, 300);
        let mut layout = Layout::new(field, Some(work), &[(form, true)], vec![field]);
        let outer = rect(560, 0, 90, 900);
        layout.avoid([outer]);
        let popup = layout.position(work, 320, 92, 16, 224).unwrap();
        assert_eq!(layout.form, Some(form));
        assert_eq!(popup.left, 1120);
        assert!(!intersects(popup, outer));
    }

    #[test]
    fn no_form_uses_browser_edge_and_respects_negative_coordinates_and_taskbar() {
        let content = rect(-1540, 80, 1260, 850);
        let field = rect(-1180, 775, 360, 40);
        let layout = Layout::new(field, Some(content), &[], vec![field]);
        assert_eq!(
            layout.position(rect(-1600, 0, 1600, 860), 320, 100, 16, 224),
            Some(rect(-600, 760, 320, 100))
        );
    }

    #[test]
    fn shrinks_on_right_before_trying_left_or_vertical_gaps() {
        let field = rect(500, 220, 320, 40);
        let layout = Layout::new(field, None, &[], vec![]);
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
        let layout = Layout::new(field, None, &[], vec![field, button]);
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
