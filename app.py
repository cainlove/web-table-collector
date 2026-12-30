"""Web table collector with a small desktop GUI.

The browser is intentionally visible so the user can complete authentication
and any MFA steps themselves. The collector only reads the current page DOM
and clicks a clearly labelled next-page control.
"""

from __future__ import annotations

import json
import queue
import re
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from dataclasses import dataclass
from tkinter import filedialog, messagebox, ttk
from typing import Any


@dataclass
class BrowserSession:
    playwright: Any
    browser: Any
    context: Any
    page: Any


JS_SCAN_TABLE = r"""
() => {
  const visible = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
  };
  const clean = x => (x || '').replace(/\s+/g, ' ').trim();
  const dataWord = h => /(ip|mac|地址|时间|描述|状态|命中|来源|攻击|受害|结果|名称|级别|启用|生效)/i.test(h);
  const actionWord = h => /^(添加|删除|导入|导出|刷新|清除命中数|匹配模式|\+|\?)$/.test(h);
  const headerScore = hs => hs.filter(dataWord).length * 10 + hs.length - hs.filter(actionWord).length * 12;
  const tables = [...document.querySelectorAll('table,[role="table"]')].filter(visible);
  let best = null;
  for (const table of tables) {
    const rows = [...table.querySelectorAll('tr,[role="row"]')].filter(visible);
    if (!rows.length) continue;
    // Do not assume the first row is the header. Some consoles place their
    // toolbar in the same table/container before the actual list header.
    for (let i = 0; i < rows.length; i++) {
      const head = rows[i];
      let headers = [...head.querySelectorAll(':scope > th,:scope > [role="columnheader"]')].map(x => clean(x.innerText));
      if (!headers.length) headers = [...head.children].map(x => clean(x.innerText));
      const dataRows = rows.slice(i + 1).map(r => {
        let cells = [...r.querySelectorAll(':scope > td,:scope > th,:scope > [role="cell"],:scope > [role="gridcell"]')];
        if (!cells.length) cells = [...r.children];
        return cells.map(c => clean(c.innerText));
      }).filter(r => r.length && r.some(Boolean));
      const score = headerScore(headers);
      if (headers.length && dataRows.length && (!best || score > best.score ||
        (score === best.score && dataRows.length > best.rows.length)))
        best = {headers, rows: dataRows, kind: 'table', score};
    }
  }
  if (best) return best;

  // Fallback for div-based grids: identify a row containing columnheader nodes.
  const header = [...document.querySelectorAll('[role="columnheader"],th')].find(visible);
  if (header) {
    const row = header.closest('[role="row"],tr') || header.parentElement;
    const headers = [...row.querySelectorAll('[role="columnheader"],th')].map(x => clean(x.innerText));
    const root = row.parentElement;
    const rows = [...root.querySelectorAll('[role="row"],tr')].filter(x => x !== row && visible(x))
      .map(r => [...r.querySelectorAll('[role="gridcell"],[role="cell"],td')].map(c => clean(c.innerText)))
      .filter(r => r.length && r.some(Boolean));
    if (headers.length && rows.length) return {headers, rows, kind: 'grid', score: headerScore(headers)};
  }
  return null;
}
"""

JS_FIND_NEXT = r"""
() => {
  const visible = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
  };
  const disabled = el => el.disabled || el.getAttribute('aria-disabled') === 'true' ||
    el.classList.contains('disabled') || el.closest('.disabled') || el.hasAttribute('disabled');
  const text = el => ((el.innerText || el.getAttribute('aria-label') || el.title ||
    el.getAttribute('data-testid') || el.getAttribute('data-page') || '') + '').trim();
  const selector = 'button,a,[role="button"],input[type="button"],input[type="submit"],[aria-label],[title]';
  const all = [...document.querySelectorAll(selector)].filter(visible).filter(x => !disabled(x));
  const paginationRoots = [...document.querySelectorAll('[class*="pag"],[class*="Page"],[class*="page"],[role="navigation"]')]
    .filter(visible);
  const candidates = [...new Set(paginationRoots.flatMap(root => [...root.querySelectorAll(selector)]).concat(all))]
    .filter(visible).filter(x => !disabled(x));
  const exact = /^(下一页|下一頁|下页|next|next page|>|›|»|\u00bb|→|⟩|❯)$/i;
  const likely = candidates.find(x => exact.test(text(x))) || candidates.find(x =>
    /(下一页|下一頁|下页|next page|next|下一页|›|»|→|⟩|❯)/i.test(text(x)));
  return likely ? {tag: likely.tagName, text: text(likely)} : null;
}
"""

JS_FIND_FIRST = r"""
() => {
  const visible = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
  };
  const disabled = el => el.disabled || el.getAttribute('aria-disabled') === 'true' ||
    el.classList.contains('disabled') || el.closest('.disabled') || el.hasAttribute('disabled');
  const text = el => ((el.innerText || el.getAttribute('aria-label') || el.title || '') + '').trim();
  const candidates = [...document.querySelectorAll('button,a,[role="button"],input[type="button"],input[type="submit"]')]
    .filter(visible).filter(x => !disabled(x));
  const first = candidates.find(x => /^(首页|first|first page)$/i.test(text(x)));
  return first ? {text: text(first)} : null;
}
"""

JS_PAGE_INFO = r"""
() => {
  const text = document.body ? document.body.innerText : '';
  // Common labels: 第 3 / 19 页, 第3/19页, 第1页/共36页, 1-20/36.
  let match = text.match(/第\s*(\d+)\s*\/\s*(\d+)\s*页/);
  if (!match) match = text.match(/第\s*(\d+)\s*页\s*[\/／]\s*共\s*(\d+)\s*页/);
  if (!match) match = text.match(/(?:^|\s)(\d+)\s*[-~至]\s*\d+\s*[\/／,，]?\s*(?:共\s*)?(\d+)\s*(?:页|条)?/);
  return match ? {current: Number(match[1]), total: Number(match[2])} : null;
}
"""

JS_SCAN_ALTERNATIVE = r"""
() => {
  const visible = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
  };
  const clean = x => (x || '').replace(/\s+/g, ' ').trim();
  const dataWord = h => /(ip|mac|地址|时间|描述|状态|命中|来源|攻击|受害|结果|名称|级别|启用|生效)/i.test(h);
  const actionWord = h => /^(添加|删除|导入|导出|刷新|清除命中数|匹配模式|\+|\?)$/.test(h);
  const score = hs => hs.filter(dataWord).length * 10 + hs.length - hs.filter(actionWord).length * 12;
  const textCells = row => [...row.children].filter(visible).map(x => clean(x.innerText));
  const candidates = [];

  // Some Vue/React grids do not use table, tr, or ARIA roles. Look for a
  // visible row whose direct cells look like real data headers, then read its
  // sibling rows with the same layout.
  for (const row of [...document.querySelectorAll('div,section,ul,ol')].filter(visible)) {
    const headers = textCells(row);
    if (headers.length < 3 || headers.length > 30 || score(headers) < 10) continue;
    const parent = row.parentElement;
    if (!parent || !visible(parent)) continue;
    const rows = [...parent.children].filter(x => x !== row && visible(x)).map(textCells)
      .filter(cells => cells.length >= Math.max(2, headers.length - 1) && cells.some(Boolean));
    if (rows.length) candidates.push({headers, rows, kind: 'generic', score: score(headers)});
  }
  candidates.sort((a, b) => b.score * 1000 + b.rows.length - (a.score * 1000 + a.rows.length));
  return candidates;
}
"""

JS_SCAN_BY_KEYWORDS = r"""
(keywordText) => {
  const visible = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
  };
  const clean = x => (x || '').replace(/\s+/g, ' ').trim();
  const keys = keywordText.split(/[,，;；\s]+/).map(x => clean(x).toLowerCase()).filter(Boolean);
  if (!keys.length) return null;
  const candidates = [];
  const tables = [...document.querySelectorAll('table,[role="table"]')].filter(visible);
  for (const table of tables) {
    const rows = [...table.querySelectorAll('tr,[role="row"]')].filter(visible);
    for (let i = 0; i < rows.length; i++) {
      const head = rows[i];
      let headers = [...head.querySelectorAll(':scope > th,:scope > [role="columnheader"]')].map(x => clean(x.innerText));
      if (!headers.length) headers = [...head.children].map(x => clean(x.innerText));
      const joined = headers.join(' ').toLowerCase();
      const matched = keys.filter(k => joined.includes(k));
      if (!matched.length) continue;
      const dataRows = rows.slice(i + 1).map(r => {
        let cells = [...r.querySelectorAll(':scope > td,:scope > th,:scope > [role="cell"],:scope > [role="gridcell"]')];
        if (!cells.length) cells = [...r.children];
        return cells.map(c => clean(c.innerText));
      }).filter(r => r.length && r.some(Boolean));
      if (dataRows.length) candidates.push({headers, rows: dataRows, kind: 'keyword-table', score: matched.length * 100 + dataRows.length});
    }
  }
  // Also support div-based grids when they expose row/column ARIA roles.
  for (const row of [...document.querySelectorAll('[role="row"],tr')].filter(visible)) {
    const headers = [...row.children].map(x => clean(x.innerText));
    const joined = headers.join(' ').toLowerCase();
    const matched = keys.filter(k => joined.includes(k));
    if (!matched.length) continue;
    const root = row.parentElement;
    if (!root) continue;
    const dataRows = [...root.children].filter(x => x !== row && visible(x)).map(r =>
      [...r.children].map(c => clean(c.innerText))).filter(r => r.length && r.some(Boolean));
    if (dataRows.length) candidates.push({headers, rows: dataRows, kind: 'keyword-grid', score: matched.length * 100 + dataRows.length});
  }
  candidates.sort((a, b) => b.score - a.score);
  return candidates[0] || null;
}
"""

JS_SCAN_BY_CONTENT = r"""
(contentText) => {
  const visible = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
  };
  const clean = x => (x || '').replace(/\s+/g, ' ').trim();
  const wanted = contentText.trim().toLowerCase();
  const dataWord = h => /(ip|mac|地址|时间|描述|状态|命中|来源|攻击|受害|结果|名称|级别|启用|生效)/i.test(h);
  const headerScore = (hs, dataLength) => {
    const semantic = hs.filter(dataWord).length;
    const shape = dataLength ? Math.max(0, 30 - Math.abs(hs.length - dataLength) * 10) : 0;
    return semantic * 100 + shape + Math.min(hs.length, 20);
  };
  if (!wanted) return null;
  const candidates = [];

  for (const table of [...document.querySelectorAll('table,[role="table"]')].filter(visible)) {
    const rows = [...table.querySelectorAll('tr,[role="row"]')].filter(visible);
    const rowCells = row => {
      let cells = [...row.querySelectorAll(':scope > th,:scope > td,:scope > [role="cell"],:scope > [role="gridcell"]')];
      if (!cells.length) cells = [...row.children];
      return cells.map(c => clean(c.innerText));
    };
    const values = rows.map(rowCells);
    for (let dataIndex = 0; dataIndex < values.length; dataIndex++) {
      if (!values[dataIndex].some(v => v.toLowerCase().includes(wanted))) continue;
      let headerIndex = -1, bestScore = -1;
      // Search all preceding rows. Group rows such as “本地” normally have
      // one cell and lose to the real multi-column header by shape/keywords.
      for (let i = 0; i < dataIndex; i++) {
        const score = headerScore(values[i], values[dataIndex].length);
        if (values[i].length >= 2 && values[i].filter(Boolean).length >= 2 && score > bestScore) {
          bestScore = score; headerIndex = i;
        }
      }
      if (headerIndex < 0) continue;
      const headerLength = values[headerIndex].length;
      const rowsAfter = values.slice(headerIndex + 1).filter(r =>
        r.length >= Math.max(2, headerLength - 1) && r.some(Boolean));
      candidates.push({headers: values[headerIndex], rows: rowsAfter, kind: 'content-table', score: bestScore + rowsAfter.length});
    }
  }
  candidates.sort((a, b) => b.score - a.score);
  return candidates[0] || null;
}
"""

JS_SCAN_BY_HEADERS = r"""
(targetHeaders) => {
  const visible = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
  };
  const clean = x => (x || '').replace(/\s+/g, ' ').trim();
  const wanted = targetHeaders.map(x => clean(x).toLowerCase()).filter(Boolean);
  let best = null;
  for (const table of [...document.querySelectorAll('table,[role="table"]')].filter(visible)) {
    const rows = [...table.querySelectorAll('tr,[role="row"]')].filter(visible);
    const rowCells = row => {
      let cells = [...row.querySelectorAll(':scope > th,:scope > td,:scope > [role="columnheader"],:scope > [role="cell"],:scope > [role="gridcell"]')];
      if (!cells.length) cells = [...row.children];
      return cells.map(c => clean(c.innerText));
    };
    const values = rows.map(rowCells);
    for (let i = 0; i < values.length; i++) {
      const row = values[i].map(x => x.toLowerCase());
      const matches = wanted.filter(h => row.some(x => x && (x === h || x.includes(h) || h.includes(x))));
      if (matches.length < Math.max(1, Math.ceil(wanted.length * 0.5))) continue;
      const dataRows = values.slice(i + 1).filter(r => r.length >= Math.max(2, wanted.length - 1) && r.some(Boolean));
      const score = matches.length * 100 + (row.length === wanted.length ? 50 : 0) + dataRows.length;
      if (!best || score > best.score) best = {headers: values[i], rows: dataRows, kind: 'fixed-header', score};
    }
  }
  return best;
}
"""


JS_SAMPLE_TABLE = r"""
args => {
 const clean = x => (x || '').replace(/\s+/g, ' ').trim();
 const visible = e => e.getBoundingClientRect().width > 0 && e.getBoundingClientRect().height > 0;
 const cells = r => [...r.children].map(c => clean(c.innerText));
 if (args.sample) {
   const found = [];
   for (const row of document.querySelectorAll('tr,[role="row"],div')) {
     if (!visible(row)) continue;
     const values = cells(row);
     for (let offset = 0; offset <= values.length - args.sample.length; offset++) {
       if (values.length > args.sample.length + 2) continue;
       if (!args.sample.every((v, i) => clean(v) === values[offset+i])) continue;
       if (found.some(f => f.row === row)) continue;
       found.push({row, offset});
     }
   }
   if (!found.length) return null;
   const roots = [...new Set(found.map(f => f.row.parentElement))];
   if (roots.length !== 1) return {error: '示例匹配到多个列表，请使用更完整的第一行数据。'};
   const hit = found[0];
   window.__collectorSample = {root: hit.row.parentElement, offset: hit.offset,
     tag: hit.row.tagName, size: cells(hit.row).length};
 }
 const binding = window.__collectorSample;
 if (!binding || !binding.root.isConnected) return null;
 const rows = [...binding.root.children].filter(r => visible(r) && r.tagName === binding.tag)
   .map(cells).filter(v => v.length === binding.size)
   .map(v => v.slice(binding.offset, binding.offset + args.headers.length))
   .filter(v => v.some(Boolean) && !v.every((x,i) => x === args.headers[i]));
 return {headers: args.headers, rows};
}
"""


def align_columns(source_headers, rows, target_headers):
    """Map by header position, retaining empty cells and skipping utility columns."""
    normalize = lambda value: re.sub(r'\s+', '', value).casefold()
    source = [normalize(h) for h in source_headers]
    indices = []
    for header in target_headers:
        key = normalize(header)
        hits = [i for i, name in enumerate(source) if name == key]
        if not hits:
            hits = [i for i, name in enumerate(source) if name and key and
                    (key in name or name in key)]
        if len(hits) != 1 or hits[0] in indices:
            raise RuntimeError(f'无法唯一对应列“{header}”。实际表头：{source_headers}。空数据允许保留，但不能猜测缺失列位置。')
        indices.append(hits[0])
    aligned = []
    for row in rows:
        if len(row) != len(source_headers):
            raise RuntimeError('数据行与页面表头结构不同，无法确认空列位置；已停止导出以避免错列。')
        aligned.append([row[i] for i in indices])
    return aligned


JS_SKYEYE = r"""
() => {
 const visible = e => e && e.getBoundingClientRect().width > 0;
 const head = [...document.querySelectorAll('.q-table__header-wrapper > table')].find(visible);
 const body = [...document.querySelectorAll('.q-table__body-wrapper > table')].find(visible);
 const pager = [...document.querySelectorAll('.q-pagination')].find(visible);
 if (!head || !body || !pager) return null;
 const text = e => (e.textContent || '').replace(/\s+/g, ' ').trim();
 const columns = [...head.rows[0].cells].map((c,i) => ({name:text(c),i}))
   .filter(c => c.name && c.name !== '操作');
 const rows = [...body.rows].map(r => {
   if (r.cells.length !== head.rows[0].cells.length) throw new Error('主表列数变化');
   return columns.map(c => text(r.cells[c.i]));
 });
 const input = pager.querySelector('.q-pagination__editor input');
 return {headers:columns.map(c=>c.name), rows,
   current:Number(text(pager.querySelector('.q-pager .is-active'))),
   total:Number(input?.max), count:Number(text(pager.querySelector('.q-pagination__total')).replace(/\D/g,''))};
}
"""

JS_QIANXIN = r"""
() => {
 const base = 'policy_wblist_mainGrid';
 const head = document.getElementById(base + '-hd-tb');
 if (!head || !head.getBoundingClientRect().width) return null;
 const clean = e => (e?.innerText || '').replace(/\s+/g, ' ').trim();
 const columns = [...head.querySelectorAll('[id]')].filter(e =>
   new RegExp('^' + base + '-grid-head\\d+$').test(e.id))
   .map(e => ({name: clean(e), number: e.id.match(/\d+$/)[0]}))
   .filter(c => c.name && c.name !== '操作');
 if (!columns.length) return null;
 const records = [...document.querySelectorAll('[id^="' + base + '-rowdata-"]')]
   .filter(e => e.getBoundingClientRect().height > 0);
 const rows = records.map(row => columns.map(c => {
   const cell = row.querySelector('[id="' + base + '-col-' + c.number + '"]');
   if (!cell) throw new Error('缺失数据单元格 col-' + c.number);
   const text = clean(cell);
   if (text) return text;
   const img = cell.querySelector('img');
   if (img) return img.getAttribute('alt') || img.getAttribute('title') ||
     img.getAttribute('aria-label') || '图标（状态未解析）';
   return '';
 }));
 const current = Number(document.getElementById(base + '-currcount')?.value);
 const text = document.body.innerText;
 const totals = [...text.matchAll(/页\s*共\s*(\d+)\s*页/g)];
 const total = totals.length === 1 ? Number(totals[0][1]) : null;
 return {headers: columns.map(c => c.name), rows, current, total};
}
"""


class Collector:
    def __init__(self, log):
        self.log = log
        self.session: BrowserSession | None = None
        self.alt_index = 0
        self.target_headers: list[str] | None = None

    def open(self, url: str):
        from playwright.sync_api import sync_playwright
        if self.session:
            self.session.page.goto(url, wait_until='domcontentloaded', timeout=60000)
            return
        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=False)
        # Many internal security consoles use a self-signed certificate. The
        # user has explicitly supplied the URL, so allow that browser session
        # to display the internal page instead of stopping at the certificate
        # warning. This does not disable any login or page permissions.
        context = browser.new_context(
            viewport={'width': 1440, 'height': 900},
            accept_downloads=True,
            ignore_https_errors=True,
        )
        page = context.new_page()
        page.goto(url, wait_until='domcontentloaded', timeout=60000)
        self.session = BrowserSession(pw, browser, context, page)

    def scan(self):
        self.sample_frame = None
        self.manual_mode = False
        sky = self._skyeye_frame()
        if sky:
            result = sky.evaluate(JS_SKYEYE)
            self.target_headers = result['headers']
            return result
        adapter = self._qianxin_frame()
        if adapter:
            result = adapter.evaluate(JS_QIANXIN)
            self.target_headers = result['headers']
            return result
        if not self.session:
            raise RuntimeError('请先打开网页')
        result = self.session.page.evaluate(JS_SCAN_TABLE)
        if result and result.get('score', 0) >= 10:
            self.target_headers = result['headers']
            return result
        alternatives = self.session.page.evaluate(JS_SCAN_ALTERNATIVE)
        if alternatives:
            self.alt_index = 0
            self.target_headers = alternatives[0]['headers']
            return alternatives[0]
        if result:
            self.target_headers = result['headers']
            return result
        raise RuntimeError('当前页面没有识别到表格。请进入列表页后再点击“读取列名”。')

    def rescan(self):
        if not self.session:
            raise RuntimeError('请先打开网页')
        alternatives = self.session.page.evaluate(JS_SCAN_ALTERNATIVE)
        if not alternatives:
            raise RuntimeError('备用识别也没有找到新的数据表头，请确认当前页面已经显示列表数据。')
        self.alt_index = (self.alt_index + 1) % len(alternatives)
        result = alternatives[self.alt_index]
        result['candidate_index'] = self.alt_index + 1
        result['candidate_total'] = len(alternatives)
        self.target_headers = result['headers']
        return result

    def scan_by_keywords(self, keyword_text: str):
        if not self.session:
            raise RuntimeError('请先打开网页')
        result = self.session.page.evaluate(JS_SCAN_BY_KEYWORDS, keyword_text)
        if not result:
            raise RuntimeError(f'没有找到包含关键词“{keyword_text}”的表头行，请更换关键词后重试。')
        self.target_headers = result['headers']
        return result

    def scan_by_content(self, content_text: str):
        self.manual_mode = False
        if not self.session:
            raise RuntimeError('请先打开网页')
        result = self.session.page.evaluate(JS_SCAN_BY_CONTENT, content_text)
        if not result:
            raise RuntimeError(f'没有找到包含内容“{content_text}”的数据行，请输入列表中实际显示的内容。')
        self.target_headers = result['headers']
        return result

    def _skyeye_frame(self):
        if not self.session:
            return None
        for frame in self.session.page.frames:
            if '/skyeye/' in frame.url and frame.locator('.q-table__header-wrapper').first.is_visible():
                return frame
        return None

    def _collect_skyeye(self, frame, selected, max_pages):
        info = frame.evaluate(JS_SKYEYE)
        if not info or not 1 <= info['total'] <= max_pages:
            raise RuntimeError('无法确认威胁分析列表总页数。')
        total, count = info['total'], info['count']
        pager = frame.locator('.q-pagination:visible')
        if info['current'] != 1:
            pager.locator('.q-pager .number').filter(has_text=re.compile('^1$')).click()
            frame.wait_for_function("() => document.querySelector('.q-pager .is-active')?.textContent.trim() === '1'", timeout=15000)
        output = []
        for number in range(1, total + 1):
            frame.wait_for_timeout(800)
            info = frame.evaluate(JS_SKYEYE)
            if not info or info['current'] != number or info['total'] != total or info['count'] != count:
                raise RuntimeError('列表页码或总量变化，请固定查询条件后重试。')
            if not info['rows']:
                raise RuntimeError('当前页未加载数据，停止导出。')
            output.extend({h:r[i] for i,h in enumerate(info['headers']) if h in selected} for r in info['rows'])
            self.log(f'威胁分析列表：第 {number}/{total} 页，累计 {len(output)} 行。')
            if number == total:
                break
            next_button = pager.locator('.btn-next')
            if next_button.get_attribute('disabled') is not None or 'is-disabled' in (next_button.get_attribute('class') or ''):
                raise RuntimeError('下一页提前禁用，停止导出。')
            next_button.click()
            frame.wait_for_function("n => Number(document.querySelector('.q-pager .is-active')?.textContent) === n", arg=number+1, timeout=15000)
        if len(output) != count:
            raise RuntimeError(f'采集 {len(output)} 条与页面 {count} 条不符，未保存。')
        return output

    def _qianxin_frame(self):
        if not self.session:
            return None
        for frame in self.session.page.frames:
            if frame.locator('#policy_wblist_mainGrid-hd-tb').is_visible():
                return frame
        return None

    def _collect_qianxin(self, frame, selected, max_pages):
        base = '#policy_wblist_mainGrid'
        info = frame.evaluate(JS_QIANXIN)
        if not info or not info['total'] or info['total'] > max_pages:
            raise RuntimeError('无法确认该列表总页数，或超过采集上限，未执行翻页。')
        if info['current'] != 1:
            frame.locator(base + '-btn-first').click()
            frame.wait_for_function("document.getElementById('policy_wblist_mainGrid-currcount').value === '1'", timeout=15000)
        total = info['total']
        output = []
        self.log(f'已启用独立表头/数据行适配：{total} 页，下一页最多点击 {total - 1} 次。')
        for number in range(1, total + 1):
            # Allow the component's row replacement to settle after updating its page input.
            frame.wait_for_timeout(500)
            info = frame.evaluate(JS_QIANXIN)
            if not info or info['current'] != number or info['total'] != total:
                raise RuntimeError('页码或总页数发生异常变化，停止导出。')
            if not info['rows']:
                raise RuntimeError(f'第 {number} 页数据为空，停止导出。')
            output.extend({h: row[i] for i, h in enumerate(info['headers']) if h in selected}
                          for row in info['rows'])
            self.log(f'已采集第 {number}/{total} 页，共 {len(output)} 行。')
            if number == total:
                break
            frame.locator(base + '-btn-next').click()
            frame.wait_for_function("n => Number(document.getElementById('policy_wblist_mainGrid-currcount').value) === n",
                                    arg=number + 1, timeout=15000)
        return output

    def collect(self, selected: list[str], max_pages: int = 1000):
        if not self.session:
            raise RuntimeError('请先打开网页')
        sky = self._skyeye_frame()
        if sky:
            return self._collect_skyeye(sky, selected, max_pages)
        adapter = self._qianxin_frame()
        if adapter:
            return self._collect_qianxin(adapter, selected, max_pages)
        page = self.session.page
        all_rows: list[dict[str, str]] = []
        page_info = page.evaluate(JS_PAGE_INFO)
        first = page.evaluate(JS_FIND_FIRST)
        if first:
            current = page.evaluate(JS_SCAN_TABLE)
            before = json.dumps(current['rows'][:3] + current['rows'][-3:], ensure_ascii=False) if current else ''
            try:
                page.get_by_text(first['text'], exact=True).last.click(timeout=5000)
                page.wait_for_function(
                    """old => {
                      const table = (%s)();
                      if (!table || !table.rows || !table.rows.length) return false;
                      const rows = table.rows;
                      return JSON.stringify(rows.slice(0, 3).concat(rows.slice(-3))) !== old;
                    }""" % JS_SCAN_TABLE,
                    arg=before,
                    timeout=5000,
                )
                self.log('已回到首页，从第 1 页开始采集。')
            except Exception:
                # On page 1 the "首页" control is often visible but inert.
                self.log('当前已在首页，从第 1 页开始采集。')
        page_info = page.evaluate(JS_PAGE_INFO) or page_info
        total_pages = page_info['total'] if page_info and page_info.get('total', 0) > 0 else None
        if total_pages:
            self.log(f'检测到分页总数：{total_pages} 页，本次最多点击“下一页” {total_pages - 1} 次。')
        for number in range(1, (total_pages or max_pages) + 1):
            table = (self.sample_frame.evaluate(JS_SAMPLE_TABLE, {'headers': self.target_headers})
                     if getattr(self, 'sample_frame', None) else
                     page.evaluate(JS_SCAN_BY_HEADERS, self.target_headers)
                     if self.target_headers else page.evaluate(JS_SCAN_TABLE))
            if not table and not self.target_headers:
                table = page.evaluate(JS_SCAN_TABLE)
            if not table:
                raise RuntimeError(f'第 {number} 页未定位到对应数据表。表头已设置，但仍需定位数据容器；本次未导出文件。')
            headers = table['headers']
            if getattr(self, 'manual_mode', False):
                table['rows'] = align_columns(headers, table['rows'], self.target_headers)
                headers = self.target_headers
            for raw in table['rows']:
                values = list(raw) + [''] * max(0, len(headers) - len(raw))
                all_rows.append({h: values[i] if i < len(values) else '' for i, h in enumerate(headers) if h in selected})
            signature = json.dumps(table['rows'][:3] + table['rows'][-3:], ensure_ascii=False)
            nxt = page.evaluate(JS_FIND_NEXT)
            if number >= total_pages if total_pages else not nxt:
                self.log(f'已采集第 {number} 页，达到分页末页，停止翻页。')
                break
            if not nxt:
                self.log(f'已采集 {number} 页，未找到下一页按钮。')
                break
            self.log(f'已采集第 {number} 页，共 {len(all_rows)} 行；点击“{nxt["text"]}”。')
            before = signature
            clicked = page.evaluate("""label => {
              const visible = el => { const s = getComputedStyle(el), r = el.getBoundingClientRect();
                return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0; };
              const disabled = el => el.disabled || el.getAttribute('aria-disabled') === 'true' ||
                el.classList.contains('disabled') || el.closest('.disabled') || el.hasAttribute('disabled');
              const value = el => ((el.innerText || el.getAttribute('aria-label') || el.title ||
                el.getAttribute('data-testid') || el.getAttribute('data-page') || '') + '').trim();
              const exact = /^(下一页|下一頁|下页|next|next page|>|›|»|\\u00bb|→|⟩|❯)$/i;
              const els = [...document.querySelectorAll('button,a,[role="button"],input[type="button"],input[type="submit"],[aria-label],[title]')]
                .filter(visible).filter(x => !disabled(x));
              const target = els.find(x => value(x) === label) || els.find(x => exact.test(value(x)) &&
                /(下一页|下一頁|下页|next|›|»|→|⟩|❯)/i.test(value(x)));
              if (target) { target.click(); return true; }
              return false;
            }""", nxt['text'])
            if not clicked:
                page.get_by_text(nxt['text'], exact=True).last.click(timeout=5000)
            try:
                if total_pages:
                    page.wait_for_function(
                        "old => { const info = (%s)(); return info && info.current > old; }" % JS_PAGE_INFO,
                        arg=number,
                        timeout=15000,
                    )
                    continue
                # Do not read immediately after the click: many SPA tables
                # update their rows asynchronously. Compare the same compact
                # page signature used above, rather than the whole table
                # object, so the wait cannot finish before the new rows arrive.
                page.wait_for_function(
                    """old => {
                      const table = (%s)();
                      if (!table || !table.rows || !table.rows.length) return false;
                      const rows = table.rows;
                      return JSON.stringify(rows.slice(0, 3).concat(rows.slice(-3))) !== old;
                    }""" % JS_SCAN_TABLE,
                    arg=before,
                    timeout=15000,
                )
            except Exception:
                page.wait_for_timeout(2000)
        return all_rows


def save_xlsx(path: str, rows: list[dict[str, str]], selected: list[str]):
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font
    except ImportError as exc:
        raise RuntimeError('未安装 openpyxl，请先运行：pip install -r requirements.txt') from exc
    wb = Workbook()
    ws = wb.active
    ws.title = '统计结果'
    ws.append(selected)
    for cell in ws[1]:
        cell.font = Font(bold=True)
    for row in rows:
        ws.append([row.get(col, '') for col in selected])
    ws.freeze_panes = 'A2'
    ws.auto_filter.ref = ws.dimensions
    for column in ws.columns:
        letter = column[0].column_letter
        max_len = min(45, max([len(str(c.value or '')) for c in column] + [len(letter)]))
        ws.column_dimensions[letter].width = max(12, max_len + 2)

    summary = wb.create_sheet('汇总')
    summary.append(['项目', '数值'])
    summary.append(['数据行数', len(rows)])
    summary.append(['统计列数', len(selected)])
    for col in selected:
        values = [r.get(col, '') for r in rows if r.get(col, '') != '']
        summary.append([f'{col}（去重值数）', len(set(values))])
    summary['A1'].font = summary['B1'].font = Font(bold=True)
    grouped = wb.create_sheet('组合统计')
    grouped_headers = selected + ['次数']
    grouped.append(grouped_headers)
    for cell in grouped[1]:
        cell.font = Font(bold=True)
    counts = Counter(tuple(row.get(col, '') for col in selected) for row in rows)
    for values, count in counts.most_common():
        grouped.append(list(values) + [count])
    grouped.freeze_panes = 'A2'
    grouped.auto_filter.ref = grouped.dimensions
    wb.save(path)


def parse_manual_headers(text):
    headers = [item.strip() for item in re.split('[，,]', text.strip())]
    if not all(headers):
        raise ValueError('请输入表头名称，不要留空列或在末尾多加逗号。')
    if len(set(headers)) != len(headers):
        raise ValueError('表头名称不能重复，请为同名列添加区别。')
    return headers


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('网页列表统计与 Excel 导出')
        self.geometry('760x600')
        self.minsize(680, 500)
        self.collector = Collector(self.log)
        # Playwright objects are thread-affine. Keep open/scan/collect on one
        # worker thread for the entire lifetime of the browser session.
        self.browser_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix='browser-worker')
        self.events: queue.Queue = queue.Queue()
        self.headers: list[str] = []
        self.checks: dict[str, tk.BooleanVar] = {}
        self._build()
        self.after(150, self._poll)
        self.protocol('WM_DELETE_WINDOW', self._close)

    def _build(self):
        pad = {'padx': 10, 'pady': 6}
        top = ttk.LabelFrame(self, text='1. 打开列表页')
        top.pack(fill='x', **pad)
        self.url = ttk.Entry(top)
        self.url.pack(side='left', fill='x', expand=True, padx=8, pady=8)
        self.url.insert(0, 'https://')
        self.open_btn = ttk.Button(top, text='打开网页', command=self.open_page)
        self.open_btn.pack(side='left', padx=4)
        self.scan_btn = ttk.Button(top, text='读取列名', command=self.scan_page, state='disabled')
        self.scan_btn.pack(side='left', padx=4)

        note = ttk.Label(self, text='浏览器会保持可见：需要登录、验证码或选择查询条件时，请直接在浏览器中完成。', foreground='#555')
        note.pack(anchor='w', padx=18)
        manual = ttk.LabelFrame(self, text='自动识别失败时：输入表头和第一行数据，空列保留逗号')
        manual.pack(fill='x', **pad)
        ttk.Label(manual, text='表头').pack(anchor='w', padx=6)
        self.manual_headers = ttk.Entry(manual)
        self.manual_headers.pack(fill='x', padx=6)
        ttk.Label(manual, text='第一行数据（空白列用连续的“，”，末列为空时保留末尾逗号）').pack(anchor='w', padx=6)
        self.sample_values = ttk.Entry(manual)
        self.sample_values.pack(fill='x', padx=6)
        self.rescan_btn = ttk.Button(manual, text='按表头和首行识别', command=self.apply_manual_headers, state='disabled')
        self.rescan_btn.pack(anchor='e', padx=6, pady=5)
        box = ttk.LabelFrame(self, text='2. 选择要导出的列（未勾选时不会写入 Excel）')
        box.pack(fill='both', expand=True, **pad)
        self.columns = ttk.Frame(box)
        self.columns.pack(fill='both', expand=True, padx=8, pady=8)
        self.column_hint = ttk.Label(self.columns, text='打开列表页后点击“读取列名”')
        self.column_hint.pack(anchor='w')

        actions = ttk.Frame(self)
        actions.pack(fill='x', **pad)
        self.select_all_btn = ttk.Button(actions, text='全选', command=lambda: self.set_all(True), state='disabled')
        self.select_all_btn.pack(side='left')
        self.clear_btn = ttk.Button(actions, text='清空', command=lambda: self.set_all(False), state='disabled')
        self.clear_btn.pack(side='left', padx=5)
        self.export_btn = ttk.Button(actions, text='自动翻页并导出 Excel', command=self.export, state='disabled')
        self.export_btn.pack(side='right')
        logbox = ttk.LabelFrame(self, text='运行日志')
        logbox.pack(fill='both', **pad)
        self.output = tk.Text(logbox, height=7, state='disabled', wrap='word')
        self.output.pack(fill='both', expand=True, padx=6, pady=6)

    def log(self, text):
        self.events.put(('log', text))

    def _poll(self):
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == 'log':
                    self.output.configure(state='normal')
                    self.output.insert('end', time.strftime('[%H:%M:%S] ') + payload + '\n')
                    self.output.see('end')
                    self.output.configure(state='disabled')
                elif kind == 'state' and payload == 'opened':
                    self.open_btn.configure(state='normal')
                    self.scan_btn.configure(state='normal')
                    self.rescan_btn.configure(state='normal')
                elif kind == 'scan': self._show_headers(payload)
                elif kind == 'done':
                    messagebox.showinfo('完成', f'已导出 {payload[0]} 行到：\n{payload[1]}')
                    self.export_btn.configure(state='normal')
                elif kind == 'error':
                    messagebox.showerror('操作失败', str(payload))
                    self.open_btn.configure(state='normal'); self.scan_btn.configure(state='normal'); self.rescan_btn.configure(state='normal'); self.export_btn.configure(state='normal')
        except queue.Empty:
            pass
        self.after(150, self._poll)

    def open_page(self):
        url = self.url.get().strip()
        if not re.match(r'^https?://', url):
            messagebox.showwarning('提示', '请输入以 http:// 或 https:// 开头的网址')
            return
        self.open_btn.configure(state='disabled')
        self.log('正在打开浏览器…')
        self.browser_worker.submit(self._open_worker, url)

    def _open_worker(self, url):
        try:
            self.collector.open(url)
            self.events.put(('log', '网页已打开。请在浏览器中登录并进入列表页，然后点击“读取列名”。'))
            self.events.put(('state', 'opened'))
        except Exception as exc: self.events.put(('error', exc))

    def scan_page(self):
        self.scan_btn.configure(state='disabled')
        self.browser_worker.submit(self._scan_worker)

    def apply_manual_headers(self):
        try:
            headers = parse_manual_headers(self.manual_headers.get())
            sample = [v.strip() for v in re.split('[，,]', self.sample_values.get())]
            if len(sample) != len(headers) or not any(sample):
                raise ValueError(f'表头 {len(headers)} 列，首行数据 {len(sample)} 列。请用连续逗号保留空列，且至少输入一个非空值。')
        except ValueError as exc:
            messagebox.showwarning('表头输入', str(exc))
            return
        self.browser_worker.submit(self._manual_headers_worker, headers, sample)

    def _manual_headers_worker(self, headers, sample):
        try:
            if not self.collector.session:
                raise RuntimeError('请先打开网页。')
            matches = []
            for frame in self.collector.session.page.frames:
                result = frame.evaluate(JS_SAMPLE_TABLE, {'headers': headers, 'sample': sample})
                if result and result.get('error'):
                    raise RuntimeError(result['error'])
                if result:
                    matches.append((frame, result))
            if len(matches) != 1:
                raise RuntimeError('未找到唯一对应的数据列表，请核对首行内容及空列位置。')
            self.collector.sample_frame = matches[0][0]
            self.collector.target_headers = headers
            self.collector.manual_mode = True
            self.events.put(('scan', {'headers': headers, 'manual': True}))
            self.log('首行样本匹配成功，已绑定数据容器；空白列按原位置保留。')
        except Exception as exc:
            self.events.put(('error', exc))

    def rescan_page(self):
        self.keyword_scan_page()

    def keyword_scan_page(self):
        content = self.keyword.get().strip()
        if not content:
            messagebox.showwarning('提示', '请输入列表中实际显示的内容，例如：91.92.47.235')
            return
        self.rescan_btn.configure(state='disabled')
        self.log(f'正在按列表内容定位数据行并识别表头：{content}')
        self.browser_worker.submit(self._content_scan_worker, content)

    def _scan_worker(self):
        try: self.events.put(('scan', self.collector.scan()))
        except Exception as exc: self.events.put(('error', exc))

    def _rescan_worker(self):
        try: self.events.put(('scan', self.collector.rescan()))
        except Exception as exc: self.events.put(('error', exc))

    def _keyword_scan_worker(self, keyword):
        try: self.events.put(('scan', self.collector.scan_by_keywords(keyword)))
        except Exception as exc: self.events.put(('error', exc))

    def _content_scan_worker(self, content):
        try: self.events.put(('scan', self.collector.scan_by_content(content)))
        except Exception as exc: self.events.put(('error', exc))

    def _show_headers(self, result):
        self.headers = [h for h in result['headers'] if h]
        for child in self.columns.winfo_children(): child.destroy()
        self.checks = {}
        for i, header in enumerate(self.headers):
            var = tk.BooleanVar(value=True)
            self.checks[header] = var
            ttk.Checkbutton(self.columns, text=header, variable=var, command=self._update_export_state).grid(row=i // 3, column=i % 3, sticky='w', padx=12, pady=6)
        self.select_all_btn.configure(state='normal'); self.clear_btn.configure(state='normal'); self.scan_btn.configure(state='normal'); self.rescan_btn.configure(state='normal')
        self._update_export_state()
        candidate_note = ''
        if result.get('candidate_total'):
            candidate_note = f'（备用候选 {result["candidate_index"]}/{result["candidate_total"]}）'
        verb = '已使用手动输入的' if result.get('manual') else '识别到'
        self.log(f'{verb} {len(self.headers)} 个列名{candidate_note}：' + '、'.join(self.headers))

    def set_all(self, value):
        for var in self.checks.values(): var.set(value)
        self._update_export_state()

    def _update_export_state(self):
        self.export_btn.configure(state='normal' if any(v.get() for v in self.checks.values()) else 'disabled')

    def export(self):
        selected = [h for h, var in self.checks.items() if var.get()]
        if not selected: return
        path = filedialog.asksaveasfilename(title='保存统计结果', defaultextension='.xlsx', filetypes=[('Excel 文件', '*.xlsx')], initialfile='网页列表统计.xlsx')
        if not path: return
        self.export_btn.configure(state='disabled')
        self.browser_worker.submit(self._export_worker, selected, path)

    def _export_worker(self, selected, path):
        try:
            self.log('开始自动翻页采集…')
            rows = self.collector.collect(selected)
            save_xlsx(path, rows, selected)
            self.events.put(('done', (len(rows), path)))
        except Exception as exc: self.events.put(('error', exc))

    def _close(self):
        try:
            if self.collector.session:
                self.collector.session.browser.close(); self.collector.session.playwright.stop()
        except Exception: pass
        self.browser_worker.shutdown(wait=False, cancel_futures=True)
        self.destroy()


if __name__ == '__main__':
    App().mainloop()
