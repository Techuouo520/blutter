#!/usr/bin/env python3
"""Unified, clean IDA Pro search panel for Blutter xref_strings.json and xref_calls.json."""

import json
import os
import re
import sys

import ida_kernwin

try:
	from PySide6 import QtCore, QtWidgets
except ImportError:
	from PyQt5 import QtCore, QtWidgets

_MAX_ROWS = 1500
_SDK_PREFIXES = (
	"[dart:",
	"[package:flutter/",
	"[package:vector_math/",
	"[package:meta/",
	"[package:collection/",
	"[package:typed_data/",
	"[package:async/",
	"[package:characters/",
	"[package:material_color_utilities/",
	"[package:sky_engine/",
)
_WS_RE = re.compile(r"\s+")
_FORM = None


def _find_out_dir():
	script_dir = os.path.dirname(os.path.abspath(__file__))
	for candidate in (os.path.dirname(script_dir), script_dir):
		if os.path.isfile(os.path.join(candidate, "xref_strings.json")) or os.path.isfile(
			os.path.join(candidate, "xref_calls.json")
		):
			return candidate
	picked = ida_kernwin.ask_file(False, "*.json", "Select xref_strings.json or xref_calls.json")
	if picked:
		return os.path.dirname(os.path.abspath(picked))
	return None


def _short_fn(full_name):
	if full_name.startswith("["):
		idx = full_name.find("] ")
		if idx != -1:
			return full_name[idx + 2 :]
	return full_name


def _is_sdk(full_name):
	return full_name.startswith(_SDK_PREFIXES)


def _clean_preview(text, max_len=96):
	s = _WS_RE.sub(" ", text).strip()
	if len(s) > max_len:
		return s[:max_len] + "..."
	return s


def _jump_ea(hex_str):
	if not hex_str:
		return
	try:
		ida_kernwin.jumpto(int(hex_str, 16))
	except Exception:
		pass


def _format_frida_hook(addr, name, file_path="", arg_count=3):
	safe_name = name.replace("\\", "\\\\").replace("'", "\\'")
	header = f"// {name} @ {addr}" + (f" ({file_path})" if file_path else "")
	return "\n".join([
		header,
		f"Interceptor.attach(libapp.add({addr}), {{",
		"    onEnter: function () {",
		"        init(this.context);",
		f"        console.log('[+] {safe_name} @ {addr}');",
		f"        for (let i = 0; i < {arg_count}; i++) {{",
		"            try {",
		"                const [tptr, cls, val] = getTaggedObjectValue(getArg(this.context, i));",
		"                console.log(`  arg[${i}] ${cls.name}@${tptr.toString().slice(2)} =`, JSON.stringify(val));",
		"            } catch (e) {}",
		"        }",
		"    },",
		"    onLeave: function () {",
		"        try {",
		"            const [tptr, cls, val] = getTaggedObjectValue(this.context.x0);",
		f"            console.log(`[-] {safe_name} => ${{cls.name}}@${{tptr.toString().slice(2)}} =`, JSON.stringify(val));",
		"        } catch (e) {}",
		"    }",
		"});",
	])


def _copy_to_clipboard(text):
	cb = QtWidgets.QApplication.clipboard()
	if cb is not None:
		cb.setText(text)


class _SimpleTableModel(QtCore.QAbstractTableModel):
	def __init__(self, headers, parent=None):
		super().__init__(parent)
		self._headers = headers
		self._rows = []

	def set_rows(self, rows):
		self.beginResetModel()
		self._rows = rows
		self.endResetModel()

	def row_at(self, row):
		if 0 <= row < len(self._rows):
			return self._rows[row]
		return None

	def rowCount(self, parent=QtCore.QModelIndex()):
		return 0 if parent.isValid() else len(self._rows)

	def columnCount(self, parent=QtCore.QModelIndex()):
		return 0 if parent.isValid() else len(self._headers)

	def headerData(self, section, orientation, role=QtCore.Qt.DisplayRole):
		if orientation == QtCore.Qt.Horizontal and role == QtCore.Qt.DisplayRole:
			return self._headers[section]
		return None

	def data(self, index, role=QtCore.Qt.DisplayRole):
		if not index.isValid():
			return None
		row = self._rows[index.row()]
		col = index.column()
		if role == QtCore.Qt.DisplayRole:
			return row["cols"][col]
		if role == QtCore.Qt.ToolTipRole:
			return row.get("tip") or row["cols"][col]
		return None


def _make_table(model, stretch_col=0):
	tv = QtWidgets.QTableView()
	tv.setModel(model)
	tv.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
	tv.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
	tv.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
	tv.setAlternatingRowColors(True)
	tv.setWordWrap(False)
	tv.verticalHeader().setVisible(False)
	tv.verticalHeader().setDefaultSectionSize(22)
	hdr = tv.horizontalHeader()
	hdr.setStretchLastSection(False)
	for i in range(model.columnCount()):
		mode = QtWidgets.QHeaderView.Stretch if i == stretch_col else QtWidgets.QHeaderView.ResizeToContents
		hdr.setSectionResizeMode(i, mode)
	return tv


class BlutterSearchForm(ida_kernwin.PluginForm):
	def __init__(self, strings_data, calls_data):
		super().__init__()
		self._strings = []
		for text, info in strings_data.items():
			refs = info.get("refs") or []
			first = refs[0] if refs else {}
			preview = _clean_preview(text)
			if not preview:
				continue
			first_fn = first.get("func", "")
			self._strings.append({
				"cols": [preview, str(info.get("total", len(refs))), _short_fn(first_fn), first.get("insn", "")],
				"tip": f"{text[:300]}\n{first_fn}\n{first.get('file', '')}",
				"search": (preview + " " + first_fn).lower(),
				"sdk": all(_is_sdk(r.get("func", "")) for r in refs) if refs else False,
				"ea": first.get("insn", "") or first.get("func_addr", ""),
				"fn_ea": first.get("addr", "") or first.get("func_addr", ""),
				"fn_name": first_fn,
				"file": first.get("file", ""),
				"raw_text": text,
				"refs": refs,
			})
		self._strings.sort(key=lambda r: (r["sdk"], -int(r["cols"][1]), r["cols"][0].lower()))

		self._calls = []
		for addr, info in calls_data.items():
			full_name = info.get("name", "")
			callers = info.get("callers") or []
			callees = info.get("callees") or []
			short_name = _short_fn(full_name)
			self._calls.append({
				"cols": [short_name, str(len(callers)), str(len(callees)), addr],
				"tip": f"{full_name}\n{info.get('file', '')}",
				"search": full_name.lower(),
				"sdk": _is_sdk(full_name),
				"ea": addr,
				"fn_name": full_name,
				"file": info.get("file", ""),
				"callers": callers,
				"callees": callees,
			})
		self._calls.sort(key=lambda r: (r["sdk"], r["cols"][0].lower()))

	def OnCreate(self, form):
		parent = self.FormToPyQtWidget(form)
		root = QtWidgets.QVBoxLayout(parent)
		root.setContentsMargins(6, 6, 6, 6)
		root.setSpacing(6)

		top = QtWidgets.QHBoxLayout()
		self._search = QtWidgets.QLineEdit()
		self._search.setPlaceholderText("Filter strings or functions... (Enter / Double-Click to jump)")
		self._search.setClearButtonEnabled(True)
		self._app_only = QtWidgets.QCheckBox("App only")
		self._app_only.setChecked(True)
		self._status = QtWidgets.QLabel("")
		top.addWidget(self._search, 1)
		top.addWidget(self._app_only)
		top.addWidget(self._status)
		root.addLayout(top)

		self._tabs = QtWidgets.QTabWidget()
		root.addWidget(self._tabs, 1)

		# Strings tab (top: strings, bottom: all refs for selected string)
		s_split = QtWidgets.QSplitter(QtCore.Qt.Vertical)
		self._s_model = _SimpleTableModel(["String", "Refs", "Function", "EA"])
		self._s_table = _make_table(self._s_model, stretch_col=0)
		self._s_refs_model = _SimpleTableModel(["Referencing Function", "File", "Insn EA"])
		self._s_refs_table = _make_table(self._s_refs_model, stretch_col=0)
		s_split.addWidget(self._s_table)
		s_split.addWidget(self._s_refs_table)
		s_split.setStretchFactor(0, 3)
		s_split.setStretchFactor(1, 1)
		self._tabs.addTab(s_split, f"Strings ({len(self._strings)})")

		# Functions tab (top: functions, bottom: callers | callees)
		f_split = QtWidgets.QSplitter(QtCore.Qt.Vertical)
		self._f_model = _SimpleTableModel(["Function", "Callers", "Callees", "EA"])
		self._f_table = _make_table(self._f_model, stretch_col=0)
		edge_split = QtWidgets.QSplitter(QtCore.Qt.Horizontal)
		self._callers_model = _SimpleTableModel(["Caller", "Kind", "Site EA"])
		self._callers_table = _make_table(self._callers_model, stretch_col=0)
		self._callees_model = _SimpleTableModel(["Callee", "Kind", "Site EA"])
		self._callees_table = _make_table(self._callees_model, stretch_col=0)
		edge_split.addWidget(self._callers_table)
		edge_split.addWidget(self._callees_table)
		f_split.addWidget(self._f_table)
		f_split.addWidget(edge_split)
		f_split.setStretchFactor(0, 3)
		f_split.setStretchFactor(1, 1)
		self._tabs.addTab(f_split, f"Functions ({len(self._calls)})")

		self._timer = QtCore.QTimer(parent)
		self._timer.setSingleShot(True)
		self._timer.setInterval(120)
		self._timer.timeout.connect(self._refresh)

		self._search.textChanged.connect(lambda _: self._timer.start())
		self._app_only.toggled.connect(lambda _: self._refresh())
		self._tabs.currentChanged.connect(lambda _: self._refresh())

		self._s_table.selectionModel().currentRowChanged.connect(self._on_string_selected)
		self._s_table.doubleClicked.connect(lambda idx: self._jump_from_model(self._s_model, idx))
		self._s_refs_table.doubleClicked.connect(lambda idx: self._jump_from_model(self._s_refs_model, idx))

		self._f_table.selectionModel().currentRowChanged.connect(self._on_func_selected)
		self._f_table.doubleClicked.connect(lambda idx: self._jump_from_model(self._f_model, idx))
		self._callers_table.doubleClicked.connect(lambda idx: self._jump_from_model(self._callers_model, idx))
		self._callees_table.doubleClicked.connect(lambda idx: self._jump_from_model(self._callees_model, idx))

		self._s_table.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
		self._s_table.customContextMenuRequested.connect(self._on_string_menu)
		self._f_table.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
		self._f_table.customContextMenuRequested.connect(self._on_func_menu)

		self._refresh()

	def _on_string_menu(self, pos):
		idx = self._s_table.indexAt(pos)
		row = self._s_model.row_at(idx.row()) if idx.isValid() else None
		if not row:
			return
		menu = QtWidgets.QMenu(self._s_table)
		act_jump = menu.addAction(f"Jump to {row['ea']}")
		act_copy_str = menu.addAction("Copy String")
		act_frida = menu.addAction("Copy Frida Hook (First Function)") if row.get("fn_ea") else None
		exec_fn = getattr(menu, "exec", None) or menu.exec_
		chosen = exec_fn(self._s_table.viewport().mapToGlobal(pos))
		if chosen == act_jump:
			_jump_ea(row.get("ea"))
		elif chosen == act_copy_str:
			_copy_to_clipboard(row.get("raw_text", ""))
		elif act_frida is not None and chosen == act_frida:
			snippet = _format_frida_hook(row["fn_ea"], row.get("fn_name", row["fn_ea"]), row.get("file", ""))
			_copy_to_clipboard(snippet)
			print(f"[Blutter] Copied Frida hook for {row.get('fn_name')} @ {row['fn_ea']}")

	def _on_func_menu(self, pos):
		idx = self._f_table.indexAt(pos)
		row = self._f_model.row_at(idx.row()) if idx.isValid() else None
		if not row:
			return
		menu = QtWidgets.QMenu(self._f_table)
		act_jump = menu.addAction(f"Jump to {row['ea']}")
		act_frida = menu.addAction("Copy Frida Hook")
		act_copy_name = menu.addAction("Copy Full Name")
		exec_fn = getattr(menu, "exec", None) or menu.exec_
		chosen = exec_fn(self._f_table.viewport().mapToGlobal(pos))
		if chosen == act_jump:
			_jump_ea(row.get("ea"))
		elif chosen == act_frida:
			snippet = _format_frida_hook(row["ea"], row.get("fn_name", row["ea"]), row.get("file", ""))
			_copy_to_clipboard(snippet)
			print(f"[Blutter] Copied Frida hook for {row.get('fn_name')} @ {row['ea']}")
		elif chosen == act_copy_name:
			_copy_to_clipboard(row.get("fn_name", ""))

	def _jump_from_model(self, model, index):
		row = model.row_at(index.row())
		if row:
			_jump_ea(row.get("ea"))

	def _refresh(self):
		kw = self._search.text().strip().lower()
		app_only = self._app_only.isChecked()
		if self._tabs.currentIndex() == 0:
			src = self._strings
			model = self._s_model
		else:
			src = self._calls
			model = self._f_model
		matched = []
		total_matched = 0
		for item in src:
			if app_only and item["sdk"]:
				continue
			if kw and kw not in item["search"]:
				continue
			total_matched += 1
			if len(matched) < _MAX_ROWS:
				matched.append(item)
		model.set_rows(matched)
		if total_matched > _MAX_ROWS:
			self._status.setText(f"{len(matched)} / {total_matched}")
		else:
			self._status.setText(f"{total_matched}")

	def _on_string_selected(self, current, _prev):
		row = self._s_model.row_at(current.row())
		if not row:
			self._s_refs_model.set_rows([])
			return
		refs_rows = []
		for r in row["refs"]:
			fn = r.get("func", "")
			ea = r.get("insn", "") or r.get("func_addr", "")
			refs_rows.append({
				"cols": [_short_fn(fn), r.get("file", ""), ea],
				"tip": fn,
				"ea": ea,
			})
		self._s_refs_model.set_rows(refs_rows)

	def _on_func_selected(self, current, _prev):
		row = self._f_model.row_at(current.row())
		if not row:
			self._callers_model.set_rows([])
			self._callees_model.set_rows([])
			return
		self._callers_model.set_rows([
			{"cols": [_short_fn(e.get("name", "")), e.get("kind", "call"), e.get("site", "")], "tip": e.get("name", ""), "ea": e.get("site", "") or e.get("addr", "")}
			for e in row["callers"]
		])
		self._callees_model.set_rows([
			{"cols": [_short_fn(e.get("name", "")), e.get("kind", "call"), e.get("site", "")], "tip": e.get("name", ""), "ea": e.get("site", "") or e.get("addr", "")}
			for e in row["callees"]
		])

	def OnClose(self, _form):
		global _FORM
		_FORM = None
		setattr(ida_kernwin, "_blutter_search_form", None)


def main():
	global _FORM
	existing = ida_kernwin.find_widget("Blutter Search")
	if existing is not None:
		ida_kernwin.activate_widget(existing, True)
		return
	out_dir = _find_out_dir()
	if not out_dir:
		print("[Blutter] Could not locate xref_strings.json / xref_calls.json")
		return
	s_path = os.path.join(out_dir, "xref_strings.json")
	c_path = os.path.join(out_dir, "xref_calls.json")
	strings_data = json.load(open(s_path, "r", encoding="utf-8")) if os.path.isfile(s_path) else {}
	calls_data = json.load(open(c_path, "r", encoding="utf-8")) if os.path.isfile(c_path) else {}
	_FORM = BlutterSearchForm(strings_data, calls_data)
	# Pin reference on ida_kernwin so exec()-based runners do not GC the form.
	setattr(ida_kernwin, "_blutter_search_form", _FORM)
	_FORM.Show("Blutter Search", options=ida_kernwin.PluginForm.WOPN_TAB | ida_kernwin.PluginForm.WOPN_RESTORE)
	target = None
	for name in ("IDA View-A", "IDA视图-A"):
		if ida_kernwin.find_widget(name) is not None:
			target = name
			break
	if target is None:
		cur = ida_kernwin.get_current_viewer()
		if cur is not None:
			target = ida_kernwin.get_widget_title(cur)
	if target and target != "Blutter Search":
		ida_kernwin.set_dock_pos("Blutter Search", target, ida_kernwin.DP_TAB)
	w = ida_kernwin.find_widget("Blutter Search")
	if w is not None:
		ida_kernwin.activate_widget(w, True)


if __name__ == "__main__":
	main()
