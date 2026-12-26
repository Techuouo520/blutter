#include "pch.h"
#include "DartDumper.h"
#include <cctype>
#include <fstream>
#include <format>
#include <set>
#include <unordered_set>
#include <ranges>
#include <iostream>
#include <sstream>
#include <numeric>
#include "Disassembler.h"
#include "DartThreadInfo.h"
#include "CodeAnalyzer.h"

#ifndef FRIDA_TEMPLATE_DIR
#define FRIDA_TEMPLATE_DIR "scripts"
#endif

// TODO: move arm64 specific code to *_arm64 file

static std::unordered_map<std::string, std::string> OP_MAP {
	{ "==", "eq" },
	{ "<", "lt" }, { ">", "gt" },
	{ "<=", "lte" }, { ">=", "gte" },
	{ "=", "assign" },
	{ "[]", "at" }, { "[]=", "at_assign" },
	{ "++", "increment" }, { "--", "decrement" },
	{ "+", "add" }, { "-", "sub" }, { "*", "mul" }, { "~/", "div" }, { "/", "divf" },
	{ "%", "mod" },
	{ "&", "LAnd" }, { "|", "LOr" }, { "^", "xor" }, { "~", "not" }, {">>", "shar"}, {"<<", "shal"}, {">>", "shr"}
};

static std::string getFunctionName4Ida(const DartFunction& dartFn, const std::string& cls_prefix)
{
	auto fnName = dartFn.Name();
	if (dartFn.IsClosure() && fnName == "<anonymous closure>") {
		return "_anon_closure";
	}

	auto periodPos = fnName.find('.');
	std::string prefix;
	if (dartFn.IsStatic() && dartFn.Kind() == DartFunction::NORMAL && periodPos != std::string::npos) {
		// this one is extension
		prefix = fnName.substr(0, periodPos + 1);
		if (prefix.starts_with("_extension#")) {
			// anonymous extension. '#' is invalid name in IDA.
			std::replace(prefix.begin(), prefix.end(), '#', '@');
		}
		fnName = fnName.substr(periodPos + 1);
	}

	if (OP_MAP.contains(fnName)) {
		return prefix + "op_" + OP_MAP[fnName];
	}
	const auto last = fnName.back();
	if (last == '=') {
		fnName.pop_back();
		return prefix + fnName + "_assign";
	}
	else if (last == '-') {
		fnName.pop_back();
		return prefix + fnName + "_neg";
	}
	else if (last == '!') {
		fnName.pop_back();
		return prefix + fnName + "_not";
	}

	switch (dartFn.Kind()) {
	case DartFunction::CONSTRUCTOR: {
		std::string name = dartFn.IsStatic() ? "factory_ctor" : "ctor";
		ASSERT(fnName.starts_with(cls_prefix));
		if (fnName[cls_prefix.length()] == '.') {
			name += '_';
			name += &fnName[cls_prefix.length() + 1];
		}
		return name;
	}
	case DartFunction::SETTER:
		return "set_" + fnName;
	case DartFunction::GETTER:
		return "get_" + fnName;
	default:
		break;
	}

	return prefix + fnName;
}

void DartDumper::Dump4Ida(std::filesystem::path outDir)
{
	std::filesystem::create_directory(outDir);
	std::ofstream of((outDir / "addNames.py").string());
	of << "import ida_auto\n";
	of << "import ida_funcs\n";
	of << "import idaapi\n\n";
	of << "def _ensure_func(start, end):\n";
	of << "\tfc = ida_funcs.get_fchunk(start)\n";
	of << "\tif fc is not None:\n";
	of << "\t\tif fc.start_ea == start and not (fc.flags & ida_funcs.FUNC_TAIL):\n";
	of << "\t\t\treturn\n";
	of << "\t\tif fc.flags & ida_funcs.FUNC_TAIL:\n";
	of << "\t\t\t_rm_tail = getattr(ida_funcs, 'remove_func_tail_ea', None)\n";
	of << "\t\t\twhile fc is not None and (fc.flags & ida_funcs.FUNC_TAIL):\n";
	of << "\t\t\t\towner_ea = getattr(fc, 'owner', idaapi.BADADDR)\n";
	of << "\t\t\t\tif owner_ea == idaapi.BADADDR:\n";
	of << "\t\t\t\t\tbreak\n";
	of << "\t\t\t\tif _rm_tail is not None:\n";
	of << "\t\t\t\t\tok = _rm_tail(owner_ea, fc.start_ea)\n";
	of << "\t\t\t\telse:\n";
	of << "\t\t\t\t\tpfn = ida_funcs.get_func(owner_ea)\n";
	of << "\t\t\t\t\tok = ida_funcs.remove_func_tail(pfn, fc.start_ea) if pfn is not None else False\n";
	of << "\t\t\t\tif not ok:\n";
	of << "\t\t\t\t\tbreak\n";
	of << "\t\t\t\tfc = ida_funcs.get_fchunk(start)\n";
	of << "\t\telif fc.start_ea < start:\n";
	of << "\t\t\tida_funcs.set_func_end(fc.start_ea, start)\n";
	of << "\tida_funcs.add_func(start, end)\n\n";
	of << "def _apply_names():\n";

	for (auto lib : app.libs) {
		std::string lib_prefix = lib->GetName();
		for (auto cls : lib->classes) {
			std::string cls_prefix = cls->Name();
			for (auto dartFn : cls->Functions()) {
				const auto ep = dartFn->Address();
				auto name = getFunctionName4Ida(*dartFn, cls_prefix);
				const auto fnSize = dartFn->Size();
				if (fnSize > 0) {
					of << std::format("\t_ensure_func({:#x}, {:#x})\n", ep, ep + fnSize);
				}
				of << std::format("\tidaapi.set_name({:#x}, \"{}_{}::{}_{:x}\")\n", ep, lib_prefix, cls_prefix, name.c_str(), ep);
				if (dartFn->HasMorphicCode()) {
					const auto payloadAddr = dartFn->PayloadAddress();
					const auto morphicAddr = dartFn->MonomorphicAddress();
					if (payloadAddr != 0 && payloadAddr != ep) {
						of << std::format("\tidaapi.set_name({:#x}, \"{}_{}::{}_{:x}_miss\")\n", payloadAddr, lib_prefix, cls_prefix, name.c_str(), ep);
					}
					if (morphicAddr != 0 && morphicAddr != ep && morphicAddr != payloadAddr) {
						of << std::format("\tidaapi.set_name({:#x}, \"{}_{}::{}_{:x}_check\")\n", morphicAddr, lib_prefix, cls_prefix, name.c_str(), ep);
					}
				}
			}
		}
	}

	for (auto& item : app.stubs) {
		auto stub = item.second;
		const auto ep = stub->Address();
		auto name = stub->FullName();
		std::replace(name.begin(), name.end(), '<', '@');
		std::replace(name.begin(), name.end(), '>', '@');
		std::replace(name.begin(), name.end(), ',', '&');
		std::replace(name.begin(), name.end(), ' ', '_');
		of << std::format("\tidaapi.set_name({:#x}, \"{}_{:x}\")\n", ep, name.c_str(), ep);
		if (stub->Size() == 0)
			continue;
		of << std::format("\t_ensure_func({:#x}, {:#x})\n", ep, ep + stub->Size());
	}

#ifndef NO_CODE_ANALYSIS
	auto escapePySingleQuoted = [](const std::string& s) {
		constexpr size_t kMaxCmtLen = 512;
		size_t limit = std::min(s.size(), kMaxCmtLen);
		if (limit < s.size()) {
			while (limit > 0 && (static_cast<unsigned char>(s[limit]) & 0xC0) == 0x80)
				--limit;
		}
		std::string out;
		out.reserve(limit + 16);
		for (size_t i = 0; i < limit; ++i) {
			const unsigned char ch = static_cast<unsigned char>(s[i]);
			switch (ch) {
			case '\\': out += "\\\\"; break;
			case '\'': out += "\\'"; break;
			case '\n': out += "\\n"; break;
			case '\r': out += "\\r"; break;
			case '\0': out += "\\x00"; break;
			default: out.push_back(static_cast<char>(ch)); break;
			}
		}
		if (s.size() > kMaxCmtLen)
			out += "...";
		return out;
	};

	const auto& pool = app.GetObjectPool();
	const auto asmRoot = outDir.parent_path() / "asm";
	std::map<int64_t, std::string> poolRawStrings;
	std::map<int64_t, std::string> poolStrs;
	std::vector<std::pair<uint64_t, int64_t>> poolRefs;
	std::vector<std::pair<uint64_t, std::string>> funcComments;
	std::vector<std::pair<uint64_t, uint64_t>> closureXrefs;
	std::vector<std::pair<uint64_t, std::string>> foldedComments;
	for (auto lib : app.libs) {
		if (lib->isInternal)
			continue;
		const std::string relFile = std::filesystem::relative(lib->CreatePath(asmRoot.string().c_str()), outDir.parent_path()).generic_string();
		for (auto cls : lib->classes) {
			for (auto dartFn : cls->Functions()) {
				std::string fcmt = "File: " + relFile + "\nSig: " + dartFn->FormatSignature();
				if (const std::string asyncFlow = dartFn->FormatAsyncFlow(); !asyncFlow.empty())
					fcmt += "\nAsync: " + asyncFlow;
				funcComments.emplace_back(dartFn->Address(), std::move(fcmt));

				auto* data = dartFn->GetAnalyzedData();
				if (!data)
					continue;
				for (const auto& asmText : data->asmTexts.Data()) {
					if (asmText.dataType != AsmText::PoolOffset)
						continue;
					const intptr_t poolIdx = dart::ObjectPool::IndexFromOffset(asmText.poolOffset);
					if (poolIdx < 0 || poolIdx >= pool.Length())
						continue;
					if (!poolStrs.contains(asmText.poolOffset)) {
						poolStrs.emplace(asmText.poolOffset, escapePySingleQuoted(getPoolObjectDescription(asmText.poolOffset, true)));
						if (pool.TypeAt(poolIdx) == dart::ObjectPool::EntryType::kTaggedObject) {
							const auto& obj = dart::Object::Handle(pool.ObjectAt(poolIdx));
							if (!obj.IsNull() && obj.IsString()) {
								std::string raw = dart::String::Cast(obj).ToCString();
								if (!raw.empty())
									poolRawStrings.emplace(asmText.poolOffset, escapePySingleQuoted(raw));
							}
						}
					}
					poolRefs.emplace_back(asmText.addr, asmText.poolOffset);
				}
				for (const auto& ilPtr : data->il_insns) {
					switch (ilPtr->Kind()) {
					case ILInstr::Call: {
						auto* call = static_cast<CallInstr*>(ilPtr.get());
						if (call->FoldedTargetAddr() != 0)
							closureXrefs.emplace_back(call->Start(), call->FoldedTargetAddr());
						if (!call->FoldedExpr().empty())
							foldedComments.emplace_back(call->Start(), call->ToString());
						break;
					}
					case ILInstr::LoadArrayElement: {
						auto* il = static_cast<LoadArrayElementInstr*>(ilPtr.get());
						if (!il->comment.empty())
							foldedComments.emplace_back(il->Start(), il->comment);
						break;
					}
					case ILInstr::StoreArrayElement: {
						auto* il = static_cast<StoreArrayElementInstr*>(ilPtr.get());
						if (!il->comment.empty())
							foldedComments.emplace_back(il->Start(), il->comment);
						break;
					}
					case ILInstr::LoadField: {
						auto* il = static_cast<LoadFieldInstr*>(ilPtr.get());
						if (!il->comment.empty())
							foldedComments.emplace_back(il->Start(), il->comment);
						break;
					}
					case ILInstr::StoreField: {
						auto* il = static_cast<StoreFieldInstr*>(ilPtr.get());
						if (!il->comment.empty())
							foldedComments.emplace_back(il->Start(), il->comment);
						break;
					}
					default:
						break;
					}
				}
			}
		}
	}

	if (!closureXrefs.empty() || !foldedComments.empty() || !poolRefs.empty() || !funcComments.empty()) {
		of << "\nimport ida_bytes\nimport ida_ida\nimport ida_nalt\nimport ida_segment\nimport ida_strlist\nimport ida_xref\n";
		of << "def apply_blutter_xrefs_and_comments():\n";
		of << "\tfunc_comments = [\n";
		for (const auto& [ea, cmt] : funcComments) {
			of << std::format("\t\t({:#x}, '{}'),\n", ea, escapePySingleQuoted(cmt));
		}
		of << "\t]\n";
		of << "\t_set_func_cmt = getattr(ida_funcs, 'set_func_cmt_ea', ida_funcs.set_func_cmt)\n";
		of << "\tfor ea, cmt in func_comments:\n";
		of << "\t\t_set_func_cmt(ea, cmt, False)\n";
		of << "\tpool_str = {\n";
		for (const auto& [off, text] : poolStrs) {
			of << std::format("\t\t{:#x}: '{}',\n", off, text);
		}
		of << "\t}\n";
		of << "\tpool_raw_strings = {\n";
		for (const auto& [off, raw] : poolRawStrings) {
			of << std::format("\t\t{:#x}: '{}',\n", off, raw);
		}
		of << "\t}\n";
		of << "\tpool_refs = [\n";
		for (const auto& [ea, off] : poolRefs) {
			of << std::format("\t\t({:#x}, {:#x}),\n", ea, off);
		}
		of << "\t]\n";
		of << "\tdef _get_segm_ea(name):\n";
		of << "\t\tif hasattr(ida_segment, 'get_segment_ea_by_name'):\n";
		of << "\t\t\treturn ida_segment.get_segment_ea_by_name(name)\n";
		of << "\t\ts = ida_segment.get_segm_by_name(name)\n";
		of << "\t\treturn s.start_ea if s is not None else idaapi.BADADDR\n";
		of << "\tstr_ea_map = {}\n";
		of << "\tif pool_raw_strings:\n";
		of << "\t\told_seg_ea = _get_segm_ea('.dart_pp_str')\n";
		of << "\t\tif old_seg_ea != idaapi.BADADDR:\n";
		of << "\t\t\tida_segment.del_segm(old_seg_ea, ida_segment.SEGMOD_SILENT)\n";
		of << "\t\tlast_seg = ida_segment.get_last_seg()\n";
		of << "\t\tmax_ea = last_seg.end_ea if last_seg is not None else ida_ida.inf_get_max_ea()\n";
		of << "\t\tbase_ea = (max_ea + 0xFFFF) & ~0xFFFF\n";
		of << "\t\tblob = bytearray()\n";
		of << "\t\tstr_spans = []\n";
		of << "\t\tfor off, raw in pool_raw_strings.items():\n";
		of << "\t\t\tdata = raw.encode('utf-8', 'ignore').replace(b'\\x00', b' ')\n";
		of << "\t\t\tif not data:\n";
		of << "\t\t\t\tcontinue\n";
		of << "\t\t\tstr_ea = base_ea + len(blob)\n";
		of << "\t\t\tstr_ea_map[off] = str_ea\n";
		of << "\t\t\tblob.extend(data)\n";
		of << "\t\t\tblob.append(0)\n";
		of << "\t\t\tstr_spans.append((str_ea, len(data) + 1))\n";
		of << "\t\tif blob and ida_segment.add_segm(0, base_ea, base_ea + len(blob), '.dart_pp_str', 'CONST'):\n";
		of << "\t\t\tida_segment.set_segm_addressing(ida_segment.getseg(base_ea), 2) if not hasattr(ida_segment, 'get_segment_ea_by_name') else None\n";
		of << "\t\t\tida_bytes.put_bytes(base_ea, bytes(blob))\n";
		of << "\t\t\tfor str_ea, str_len in str_spans:\n";
		of << "\t\t\t\tida_bytes.create_strlit(str_ea, str_len, ida_nalt.STRTYPE_C)\n";
		of << "\tfor ea, off in pool_refs:\n";
		of << "\t\tida_bytes.set_cmt(ea, pool_str[off], False)\n";
		of << "\t\tstr_ea = str_ea_map.get(off)\n";
		of << "\t\tif str_ea is not None:\n";
		of << "\t\t\tida_xref.add_dref(ea, str_ea, ida_xref.dr_O | ida_xref.XREF_USER)\n";
		of << "\tclosure_xrefs = [\n";
		for (const auto& [src, dst] : closureXrefs) {
			of << std::format("\t\t({:#x}, {:#x}),\n", src, dst);
		}
		of << "\t]\n";
		of << "\tfor src, dst in closure_xrefs:\n";
		of << "\t\tida_xref.add_cref(src, dst, ida_xref.fl_CN | ida_xref.XREF_USER)\n";
		of << "\tfolded_comments = [\n";
		for (const auto& [ea, cmt] : foldedComments) {
			of << std::format("\t\t({:#x}, '{}'),\n", ea, escapePySingleQuoted(cmt));
		}
		of << "\t]\n";
		of << "\tfor ea, cmt in folded_comments:\n";
		of << "\t\tida_bytes.set_cmt(ea, cmt, False)\n";
		of << "\tif str_ea_map:\n";
		of << "\t\ttry:\n";
		of << "\t\t\tida_strlist.build_strlist()\n";
		of << "\t\texcept Exception:\n";
		of << "\t\t\tpass\n";
	}
#endif // NO_CODE_ANALYSIS

	of << "\n_prev_auto = ida_auto.enable_auto(False)\n";
	of << "try:\n";
	of << "\tprint('Applying function names')\n";
	of << "\t_apply_names()\n";
#ifndef NO_CODE_ANALYSIS
	if (!closureXrefs.empty() || !foldedComments.empty() || !poolRefs.empty() || !funcComments.empty()) {
		of << "\tprint('Applying function comments, Dart strings (Shift+F12), pool comments and closure xrefs')\n";
		of << "\tapply_blutter_xrefs_and_comments()\n";
	}
#endif // NO_CODE_ANALYSIS
	of << "finally:\n";
	of << "\tida_auto.enable_auto(_prev_auto)\n";
	of << "print('Script finished! (Run applyStructs.py optionally for THR/PP struct offsets)')\n";

	// Keep slow op_stroff struct application in a separate optional script.
	std::ofstream sof((outDir / "applyStructs.py").string());
	auto escapePyStructCmt = [](const std::string& s) {
		std::string out;
		out.reserve(s.size() + 16);
		for (unsigned char ch : s) {
			switch (ch) {
			case '\\': out += "\\\\"; break;
			case '\'': out += "\\'"; break;
			case '\n': out += "\\n"; break;
			case '\r': out += "\\r"; break;
			case '\0': out += "\\x00"; break;
			default: out.push_back(static_cast<char>(ch)); break;
			}
		}
		return out;
	};
	auto comments = DumpStructHeaderFile((outDir / "ida_dart_struct.h").string());
	sof << R"CBLOCK(import ida_auto
import ida_bytes
import ida_pro
import ida_typeinf
import ida_ua
import idaapi
import idc
import os
try:
	import ida_struct
except ImportError:
	ida_struct = None

def _get_struct_tid(name):
	if hasattr(ida_typeinf, 'get_named_type_tid'):
		tid = ida_typeinf.get_named_type_tid(name)
		if tid != idc.BADADDR:
			return tid
	if ida_struct is not None:
		sid = idc.get_struc_id(name)
		if sid != idc.BADADDR:
			return sid
		return idc.import_type(-1, name)
	return idc.BADADDR

def _apply_stroff(insn, op_idx, tid):
	if tid == idc.BADADDR:
		return
	path = ida_pro.tid_array(1)
	path[0] = tid
	ida_bytes.op_stroff(insn, op_idx, path.cast(), 1, 0)

def create_Dart_structs():
	hdr_file = os.path.join(os.path.dirname(__file__), 'ida_dart_struct.h')
	sid1 = _get_struct_tid("DartThread")
	sid2 = _get_struct_tid("DartObjectPool")
	if sid1 == idc.BADADDR or sid2 == idc.BADADDR:
		with open(hdr_file, 'r', encoding='utf-8') as f:
			decls = f.read()
		if hasattr(ida_typeinf, 'parse_decls'):
			ida_typeinf.parse_decls(None, decls, None, ida_typeinf.HTI_DCL | ida_typeinf.HTI_PAK1)
		else:
			idaapi.idc_parse_types(hdr_file, idc.PT_FILE)
		sid1 = _get_struct_tid("DartThread")
		sid2 = _get_struct_tid("DartObjectPool")
	pool_comments = [
)CBLOCK";
	for (const auto& [offset, comment] : comments) {
		sof << "\t\t(" << offset << ", '" << escapePyStructCmt(comment) << "'),\n";
	}
	sof << R"CBLOCK(	]
	if ida_struct is not None and sid2 != idc.BADADDR:
		struc = ida_struct.get_struc(sid2)
		if struc is not None:
			for off, cmt in pool_comments:
				m = ida_struct.get_member(struc, off)
				if m is not None:
					ida_struct.set_member_cmt(m, cmt, True)
	elif sid2 != idc.BADADDR:
		tif = ida_typeinf.tinfo_t()
		if tif.get_named_type(None, "DartObjectPool"):
			udt = ida_typeinf.udt_type_data_t()
			if tif.get_udt_details(udt):
				off_to_idx = {udt[i].offset // 8: i for i in range(udt.size())}
				for off, cmt in pool_comments:
					idx = off_to_idx.get(off)
					if idx is not None:
						udt[idx].cmt = cmt
				tif.create_udt(udt)
				tif.set_named_type(None, "DartObjectPool", ida_typeinf.NTF_REPLACE)
	return sid1, sid2

_prev_auto = ida_auto.enable_auto(False)
try:
	thrs, pps = create_Dart_structs()
	print('Applying Thread and Object Pool structs (DartCls_* structs imported into Local Types)')
)CBLOCK";
	applyStruct4Ida(sof);
	sof << "finally:\n";
	sof << "\tida_auto.enable_auto(_prev_auto)\n";
	sof << "print('applyStructs finished!')\n";

	const std::filesystem::path idaSearchSrc = std::filesystem::path(FRIDA_TEMPLATE_DIR) / "blutter_search.py";
	std::error_code ec;
	if (std::filesystem::exists(idaSearchSrc, ec)) {
		std::filesystem::copy_file(idaSearchSrc, outDir / "blutter_search.py", std::filesystem::copy_options::overwrite_existing, ec);
	}
}

void DartDumper::DumpXrefs(std::filesystem::path outDir)
{
#ifndef NO_CODE_ANALYSIS
	auto escapeJson = [](const std::string& s) {
		std::string out;
		out.reserve(s.size() + 16);
		for (unsigned char ch : s) {
			switch (ch) {
			case '"': out += "\\\""; break;
			case '\\': out += "\\\\"; break;
			case '\b': out += "\\b"; break;
			case '\f': out += "\\f"; break;
			case '\n': out += "\\n"; break;
			case '\r': out += "\\r"; break;
			case '\t': out += "\\t"; break;
			default:
				if (ch < 0x20)
					out += std::format("\\u{:04x}", ch);
				else
					out.push_back(static_cast<char>(ch));
				break;
			}
		}
		return out;
	};

	struct StringRef {
		std::string func;
		uint64_t funcAddr;
		std::string file;
		uint64_t insnAddr;
	};
	struct StringEntry {
		size_t total = 0;
		std::vector<StringRef> refs;
	};
	struct CallEdge {
		uint64_t peerAddr;
		std::string peerName;
		uint64_t insnAddr;
		const char* kind;
	};
	struct CallNode {
		std::string name;
		std::string file;
		std::vector<CallEdge> callers;
		std::vector<CallEdge> callees;
	};

	constexpr size_t kMaxRefsPerString = 200;
	std::map<std::string, StringEntry> stringXrefs;
	std::map<uint64_t, CallNode> callXrefs;
	const auto& pool = app.GetObjectPool();
	const auto asmRoot = outDir / "asm";

	for (auto lib : app.libs) {
		if (lib->isInternal)
			continue;
		const std::string relFile = std::filesystem::relative(lib->CreatePath(asmRoot.string().c_str()), outDir).generic_string();
		for (auto cls : lib->classes) {
			for (auto dartFn : cls->Functions()) {
				const uint64_t fnAddr = dartFn->Address();
				const std::string fnName = dartFn->FullName();
				auto& node = callXrefs[fnAddr];
				node.name = fnName;
				node.file = relFile;

				auto* data = dartFn->GetAnalyzedData();
				if (!data)
					continue;

				for (const auto& asmText : data->asmTexts.Data()) {
					if (asmText.dataType == AsmText::PoolOffset) {
						const intptr_t poolIdx = dart::ObjectPool::IndexFromOffset(asmText.poolOffset);
						if (poolIdx >= 0 && poolIdx < pool.Length() && pool.TypeAt(poolIdx) == dart::ObjectPool::EntryType::kTaggedObject) {
							const auto& obj = dart::Object::Handle(pool.ObjectAt(poolIdx));
							if (!obj.IsNull() && obj.IsString()) {
								std::string val = dart::String::Cast(obj).ToCString();
								if (!val.empty()) {
									auto& entry = stringXrefs[std::move(val)];
									entry.total++;
									if (entry.refs.size() < kMaxRefsPerString)
										entry.refs.push_back(StringRef{ fnName, fnAddr, relFile, asmText.addr });
								}
							}
						}
					}
					else if (asmText.dataType == AsmText::Call) {
						auto* target = app.GetFunction(asmText.callAddress);
						if (target != nullptr && !target->IsStub()) {
							const uint64_t targetAddr = target->Address();
							const std::string targetName = target->FullName();
							node.callees.push_back(CallEdge{ targetAddr, targetName, asmText.addr, "call" });
							auto& targetNode = callXrefs[targetAddr];
							if (targetNode.name.empty())
								targetNode.name = targetName;
							targetNode.callers.push_back(CallEdge{ fnAddr, fnName, asmText.addr, "call" });
						}
					}
				}

				for (const auto& ilPtr : data->il_insns) {
					if (ilPtr->Kind() != ILInstr::Call)
						continue;
					auto* call = static_cast<CallInstr*>(ilPtr.get());
					const uint64_t targetAddr = call->FoldedTargetAddr();
					if (targetAddr == 0)
						continue;
					auto* target = app.GetFunction(targetAddr);
					if (target != nullptr && !target->IsStub()) {
						const std::string targetName = target->FullName();
						node.callees.push_back(CallEdge{ targetAddr, targetName, call->Start(), "closure" });
						auto& targetNode = callXrefs[targetAddr];
						if (targetNode.name.empty())
							targetNode.name = targetName;
						targetNode.callers.push_back(CallEdge{ fnAddr, fnName, call->Start(), "closure" });
					}
				}
			}
		}
	}

	{
		std::ofstream sf((outDir / "xref_strings.json").string());
		sf << "{\n";
		bool firstKey = true;
		for (const auto& [str, entry] : stringXrefs) {
			if (!firstKey)
				sf << ",\n";
			firstKey = false;
			sf << "  \"" << escapeJson(str) << "\": {\"total\": " << entry.total << ", \"refs\": [";
			for (size_t i = 0; i < entry.refs.size(); ++i) {
				if (i > 0)
					sf << ", ";
				const auto& r = entry.refs[i];
				sf << std::format("{{\"func\": \"{}\", \"addr\": \"{:#x}\", \"file\": \"{}\", \"insn\": \"{:#x}\"}}",
					escapeJson(r.func), r.funcAddr, escapeJson(r.file), r.insnAddr);
			}
			sf << "]}";
		}
		sf << "\n}\n";
	}

	{
		std::ofstream cf((outDir / "xref_calls.json").string());
		cf << "{\n";
		bool firstNode = true;
		for (const auto& [addr, node] : callXrefs) {
			if (node.callers.empty() && node.callees.empty())
				continue;
			if (!firstNode)
				cf << ",\n";
			firstNode = false;
			cf << std::format("  \"{:#x}\": {{\"name\": \"{}\", \"file\": \"{}\", \"callers\": [",
				addr, escapeJson(node.name), escapeJson(node.file));
			for (size_t i = 0; i < node.callers.size(); ++i) {
				if (i > 0)
					cf << ", ";
				const auto& e = node.callers[i];
				cf << std::format("{{\"addr\": \"{:#x}\", \"name\": \"{}\", \"insn\": \"{:#x}\", \"kind\": \"{}\"}}",
					e.peerAddr, escapeJson(e.peerName), e.insnAddr, e.kind);
			}
			cf << "], \"callees\": [";
			for (size_t i = 0; i < node.callees.size(); ++i) {
				if (i > 0)
					cf << ", ";
				const auto& e = node.callees[i];
				cf << std::format("{{\"addr\": \"{:#x}\", \"name\": \"{}\", \"insn\": \"{:#x}\", \"kind\": \"{}\"}}",
					e.peerAddr, escapeJson(e.peerName), e.insnAddr, e.kind);
			}
			cf << "]}";
		}
		cf << "\n}\n";
	}

	const std::filesystem::path queryScriptSrc = std::filesystem::path(FRIDA_TEMPLATE_DIR) / "xref_query.py";
	std::error_code ec;
	if (std::filesystem::exists(queryScriptSrc, ec)) {
		std::filesystem::copy_file(queryScriptSrc, outDir / "xref_query.py", std::filesystem::copy_options::overwrite_existing, ec);
	}
#else
	(void)outDir;
#endif // NO_CODE_ANALYSIS
}

std::vector<std::pair<intptr_t, std::string>> DartDumper::DumpStructHeaderFile(std::string outFile)
{
	std::ofstream of(outFile);

	const auto max_offset = GetThreadMaxOffset();
	auto padNo = 0;
	of << "typedef struct DartThread {\n";
	for (intptr_t i = 0; i <= max_offset; i += 8) {
		auto& name = GetThreadOffsetName((int)i);
		if (name.empty()) {
			of << "\t__int64 pad" << std::hex << padNo << ";\n";
			padNo++;
		}
		else {
			of << "\t__int64 " << name << ";\n";
		}
	}
	of << "} DartThread;\n";

	of << "typedef struct DartObjectPool {\n";
	of << "\t__int64 pad0;\n";
	of << "\t__int64 pad1;\n";

	std::vector<std::pair<intptr_t, std::string>> comments;
	const auto& pool = app.GetObjectPool();
	intptr_t num = pool.Length();

	auto& obj = dart::Object::Handle();
	for (intptr_t i = 0; i < num; i++) {
		intptr_t offset = dart::ObjectPool::OffsetFromIndex(i);
		std::string name;

		auto objType = pool.TypeAt(i);
		if (objType == dart::ObjectPool::EntryType::kTaggedObject) {
			obj = pool.ObjectAt(i);
			if (obj.IsUnlinkedCall()) {
				auto unlinkTargetType = (i + 1 < num) ? pool.TypeAt(i + 1) : dart::ObjectPool::EntryType::kImmediate;
				if (i + 1 < num && unlinkTargetType == dart::ObjectPool::EntryType::kImmediate) {
					const auto imm = pool.RawValueAt(i + 1);
					auto dartFn = app.GetFunction(imm - app.base());
					if (dartFn != nullptr) {
						name = std::format("UnlinkedCall_{:#x}_{:#x}", offset, dartFn->Address());
					}
					else {
						name = std::format("UnlinkedCall_{:#x}_{:#x}", offset, imm - app.base());
					}
				}
				else if (i + 1 < num) {
					const auto imm = pool.RawValueAt(i + 1);
					name = std::format("UnlinkedCall_{:#x}_tagged_{:#x}", offset, imm - app.base());
				}
				else {
					name = std::format("UnlinkedCall_{:#x}", offset);
				}
			}
			else {
				name = std::format("Obj_{:#x}", offset);
				auto comment = ObjectToString(obj);
				comments.push_back(std::make_pair(offset, comment));
			}
		}
		else if (objType == dart::ObjectPool::EntryType::kImmediate) {
			name = std::format("IMM_{:#x}_{:#x}", pool.RawValueAt(i), offset);
		}
		else if (objType == dart::ObjectPool::EntryType::kNativeFunction) {
			name = std::format("NativeFn_{:#x}_{:#x}", pool.RawValueAt(i), offset);
		}
		else {
			name = std::format("RAW_{:#x}_{:#x}", pool.RawValueAt(i), offset);
		}

		of << "\t__int64 " << name << ";\n";
	}

	of << "} DartObjectPool;\n\n";

	// Export non-framework Dart classes with tagged-pointer-adjusted offsets (offset - 1)
	// so pressing 'T' on [X0, #0x17] in IDA resolves directly with delta=0.
	static const std::unordered_set<std::string_view> kCKeywords = {
		"auto", "break", "case", "char", "const", "continue", "default", "do",
		"double", "else", "enum", "extern", "float", "for", "goto", "if",
		"inline", "int", "long", "register", "restrict", "return", "short",
		"signed", "sizeof", "static", "struct", "switch", "typedef", "union",
		"unsigned", "void", "volatile", "while", "class", "namespace", "template",
		"bool", "true", "false", "this", "new", "delete", "operator", "virtual"
	};
	auto sanitizeCIdent = [&](const std::string& raw) {
		std::string out;
		out.reserve(raw.size() + 2);
		for (unsigned char c : raw) {
			if (std::isalnum(c) || c == '_')
				out.push_back(static_cast<char>(c));
			else
				out.push_back('_');
		}
		if (out.empty() || std::isdigit(static_cast<unsigned char>(out.front())) || kCKeywords.contains(out))
			out.insert(out.begin(), '_');
		return out;
	};

	of << std::dec << "#pragma pack(push, 1)\n";
	std::unordered_set<std::string> emittedStructs;
	for (auto lib : app.libs) {
		if (lib->isInternal || lib->url.starts_with("dart:") ||
			lib->url.starts_with("package:flutter/") || lib->url.starts_with("package:flutter_"))
			continue;
		for (auto dartCls : lib->classes) {
			if (dartCls->IsTopClass())
				continue;
			// Collect instance fields along inheritance chain (offset -> field)
			std::map<uint32_t, const DartField*> fieldByOff;
			for (DartClass* cur = dartCls; cur != nullptr; cur = cur->Parent()) {
				for (auto* f : cur->Fields()) {
					if (!f->IsStatic() && f->Offset() >= 8) {
						fieldByOff.emplace(f->Offset(), f);
					}
				}
			}
			if (fieldByOff.empty())
				continue;

			std::string sname = "DartCls_" + sanitizeCIdent(dartCls->Name());
			if (!emittedStructs.insert(sname).second) {
				sname = std::format("DartCls_{}_{}", sanitizeCIdent(dartCls->Name()), dartCls->Id());
				if (!emittedStructs.insert(sname).second)
					continue;
			}

			of << "typedef struct " << sname << " {\n";
			uint32_t curOff = 0;
			int padIdx = 0;
			std::unordered_set<std::string> usedFieldNames;
			for (const auto& [dartOff, f] : fieldByOff) {
				const uint32_t taggedOff = dartOff - 1; // kHeapObjectTag = 1
				if (taggedOff < curOff)
					continue;
				if (taggedOff > curOff) {
					of << std::format("\tunsigned char _pad{}[{}];\n", padIdx++, taggedOff - curOff);
					curOff = taggedOff;
				}
				std::string fname = sanitizeCIdent(f->Name());
				if (!usedFieldNames.insert(fname).second) {
					fname = std::format("{}_{:#x}", fname, taggedOff);
					usedFieldNames.insert(fname);
				}
				const uint32_t fsize = dartCls->UnboxedFieldsBitmap().Get(dartOff / dart::kCompressedWordSize) ? 8 : dart::kCompressedWordSize;
				of << "\t" << (fsize == 8 ? "__int64 " : "unsigned int ") << fname << ";\n";
				curOff += fsize;
			}
			of << "} " << sname << ";\n";
		}
	}
	of << "#pragma pack(pop)\n";

	return comments;
}

void DartDumper::applyStruct4Ida(std::ostream& of)
{
	Disassembler disasmer;
	std::vector<std::pair<uint64_t, int>> thrOps;
	std::vector<std::pair<uint64_t, int>> ppOps;

	for (auto lib : app.libs) {
		if (lib->isInternal)
			continue;

		for (auto dartCls : lib->classes) {
			for (auto dartFn : dartCls->Functions()) {
				if (dartFn->PayloadSize() == 0)
					continue;

				auto insns = disasmer.Disasm((uint8_t*)dartFn->PayloadAddress() + app.base(), dartFn->PayloadSize(), dartFn->Address());

				for (uint32_t i = 0; i < insns.Count(); i++) {
					auto insn = insns.At(i);
					const auto op_count = insn.op_count();

					for (uint8_t j = 0; j < op_count; j++) {
						if (insn.ops[j].type != ARM64_OP_MEM || insn.ops[j].mem.disp == 0)
							continue;
						const auto reg = insn.ops[j].mem.base;
						if (reg == CSREG_DART_THR) {
							thrOps.emplace_back(insn.address(), (int)j);
							break;
						}
						else if (reg == CSREG_DART_PP) {
							ppOps.emplace_back(insn.address(), (int)j);
							break;
						}
					}
				}
			}
		}
	}

	of << "\tinsn = ida_ua.insn_t()\n";
	of << "\tthr_ops = [\n";
	for (const auto& [ea, opIdx] : thrOps) {
		of << std::format("\t\t({:#x}, {}),\n", ea, opIdx);
	}
	of << "\t]\n";
	of << "\tfor ea, op_idx in thr_ops:\n";
	of << "\t\tif ida_ua.decode_insn(insn, ea):\n";
	of << "\t\t\t_apply_stroff(insn, op_idx, thrs)\n";

	of << "\tpp_ops = [\n";
	for (const auto& [ea, opIdx] : ppOps) {
		of << std::format("\t\t({:#x}, {}),\n", ea, opIdx);
	}
	of << "\t]\n";
	of << "\tfor ea, op_idx in pp_ops:\n";
	of << "\t\tif ida_ua.decode_insn(insn, ea):\n";
	of << "\t\t\t_apply_stroff(insn, op_idx, pps)\n";
}

const std::string& DartDumper::getQuoteString(dart::Object& obj)
{
	const auto ptr = (intptr_t)obj.ptr();
	auto& txt = quoteStringCache[ptr];
	// because string is always quotes, empty string means inserting a new one
	if (txt.empty()) {
		txt = Util::UnescapeWithQuote(obj.ToCString());
	}
	return txt;
}

void DartDumper::DumpCode(const char* out_dir)
{
	std::filesystem::create_directory(out_dir);

	Disassembler disasmer;

	for (auto dartLib : app.libs) {
		if (dartLib->isInternal)
			continue;

		auto out_file = dartLib->CreatePath(out_dir);
		std::ofstream of(out_file);
		dartLib->PrintCommentInfo(of);

		for (auto dartCls : dartLib->classes) {
			dartCls->PrintHead(of);

			if (!dartCls->Fields().empty())
				of << "\n";
			for (auto dartField : dartCls->Fields()) {
				dartField->Print(of);
			}

			if (!dartCls->Functions().empty())
				of << "\n";
			for (auto dartFn : dartCls->Functions()) {
				dartFn->PrintHead(of);

#ifndef NO_CODE_ANALYSIS
				// use as app is loaded at zero
				if (dartFn->Size() > 0) {
					auto& asmTexts = dartFn->GetAnalyzedData()->asmTexts.Data();
					auto& il_insns = dartFn->GetAnalyzedData()->il_insns;
					auto il_itr = il_insns.begin();
					AddrRange range;
					ASSERT(!asmTexts.empty());
					for (auto& asmText : asmTexts) {
						std::string extra;
						switch (asmText.dataType) {
						case AsmText::ThreadOffset:
							extra = "THR::" + GetThreadOffsetName(asmText.threadOffset);
							break;
						case AsmText::PoolOffset:
							extra = getPoolObjectDescription(asmText.poolOffset);
							break;
						case AsmText::Boolean:
							extra = asmText.boolVal ? "true" : "false";
							break;
						case AsmText::Call: {
							auto* fn = app.GetFunction(asmText.callAddress);
							if (fn) {
								extra = fn->FullName();
								auto retCid = fn->ReturnType();
								if (retCid != dart::kIllegalCid) {
									auto retCls = app.classes.at(retCid);
									extra += std::format(" -> {} (size={:#x})", retCls->FullName(), retCls->Size());
								}
							}
							break;
						}
						}

						of << "    // ";

						if (range.Has(asmText.addr)) {
							of << "    ";
						}
						else {
							while ((*il_itr)->Start() < asmText.addr) {
								if ((*il_itr)->Kind() != ILInstr::Unknown) {
									of << std::format("{:#x}: {}\n", (*il_itr)->Start(), (*il_itr)->ToString());
									of << "    // ";
								}
								++il_itr;
							}
							if ((*il_itr)->Start() == asmText.addr) {
								if ((*il_itr)->Kind() != ILInstr::Unknown) {
									of << std::format("{:#x}: {}\n", asmText.addr, (*il_itr)->ToString());
									of << "    //     ";
									range = (*il_itr)->Range();
								}
								++il_itr;
							}
						}

						if (extra.empty())
							of << std::format("{:#x}: {}\n", asmText.addr, &asmText.text[0]);
						else
							of << std::format("{:#x}: {}  ; {}\n", asmText.addr, &asmText.text[0], extra);
					}
				}
#endif // NO_CODE_ANALYSIS

				dartFn->PrintFoot(of);
			}

			dartCls->PrintFoot(of);
		}
	}
}

// collect instance ptr to dump the full contents in DumpObjects()
static std::set<intptr_t> knownObjectPtrs;

std::string DartDumper::ObjectToString(dart::Object& obj, bool simpleForm, bool nestedObj, int depth)
{
	const auto cid = obj.GetClassId();
	//auto dartCls = app_.classes[obj.GetClassId()];

	if (obj.IsString()) {
		auto& val = getQuoteString(obj);
		if (simpleForm || depth > 0)
			return val;
		return "String: " + val;
	}

	// use TypedData or TypedDataBase ?
	if (obj.IsTypedData()) {
		//dart::kTypedDataInt32ArrayCid;
		auto& arr = dart::TypedData::Cast(obj);
		const auto arr_len = arr.Length();
		auto ptr = arr.DataAddr(0);
		std::string txt;
		if (arr_len > 0) {
			switch (arr.ElementType()) {
#define ACCUMLATE(type) { \
	auto data = (type*)ptr; \
	txt = std::accumulate(data + 1, data + arr_len, std::format("[{:#x}", data[0]), [](std::string x, type y) { return x + ", " + std::format("{:#x}", y); } ); \
}
			case dart::kInt8ArrayElement:
				ACCUMLATE(int8_t);
				break;
			case dart::kUint8ArrayElement:
			case dart::kUint8ClampedArrayElement:
				ACCUMLATE(uint8_t);
				break;
			case dart::kInt16ArrayElement:
				ACCUMLATE(int16_t);
				break;
			case dart::kUint16ArrayElement:
				ACCUMLATE(uint16_t);
				break;
			case dart::kInt32ArrayElement:
				ACCUMLATE(int32_t);
				break;
			case dart::kUint32ArrayElement:
				ACCUMLATE(uint32_t);
				break;
			case dart::kInt64ArrayElement:
				ACCUMLATE(int64_t);
				break;
			case dart::kUint64ArrayElement:
				ACCUMLATE(uint64_t);
				break;
#undef ACCUMLATE
#define ACCUMLATE(type) { \
	auto data = (type*)ptr; \
	txt = std::accumulate(data + 1, data + arr_len, std::format("[{}", data[0]), [](std::string x, type y) { return x + ", " + std::format("{}", y); } ); \
}
			case dart::kFloat32ArrayElement:
				ACCUMLATE(float);
				break;
			case dart::kFloat64ArrayElement:
				ACCUMLATE(double);
				break;
#undef ACCUMLATE
			case dart::kFloat32x4ArrayElement:
			case dart::kInt32x4ArrayElement:
			case dart::kFloat64x2ArrayElement:
				FATAL("TODO: simd array");
			}

			txt += ']';
		}
		//arr.ElementSizeInBytes();
		return std::format("{}({}) {}", app.GetClass(cid)->Name(), arr_len, txt);
	}

	switch (cid) {
	case dart::kSmiCid:
		if (simpleForm || depth > 0)
			return std::format("{:#x}", dart::Smi::Cast(obj).Value());
		return std::format("Smi: {:#x}", dart::Smi::Cast(obj).Value());
	case dart::kMintCid:
		if (simpleForm || depth > 0)
			return std::format("{:#x}", MintValue(dart::Mint::Cast(obj)));
		return std::format("Mint: {:#x}", MintValue(dart::Mint::Cast(obj)));
	case dart::kDoubleCid:
		if (simpleForm || depth > 0)
			return std::format("{}", dart::Double::Cast(obj).value());
		return std::format("Double: {}", dart::Double::Cast(obj).value());
	case dart::kBoolCid:
		return dart::Bool::Cast(obj).value() ? "true" : "false";
	case dart::kNullCid:
		return "Null";
	case dart::kSentinelCid:
		return "Sentinel";
	case dart::kSubtypeTestCacheCid:
		return "SubtypeTestCache";
	case dart::kFunctionCid: {
		// stub never be in Object Pool
		auto fnBase = app.GetFunction(dart::Function::Cast(obj).entry_point() - app.base());
		if (fnBase == nullptr || fnBase->IsStub()) {
			return std::format("Function: [unknown] ({:#x})", dart::Function::Cast(obj).entry_point() - app.base());
		}
		auto dartFn = fnBase->AsFunction();
		if (dartFn->IsClosure()) {
			auto parentFn = dartFn->GetOutermostFunction();
			if (parentFn) {
				// AOT anonymous closure contains only static information
				return std::format("AnonymousClosure: {}({:#x}), in {} ({:#x})",
					dartFn->IsStatic() ? "static " : "", dartFn->Address(),
					parentFn->FullName(), parentFn->Address());
			}
			else {
				return std::format("AnonymousClosure: {}({:#x}), of {}",
					dartFn->IsStatic() ? "static " : "", dartFn->Address(),
					dartFn->Class().FullNameWithPackage());
			}
		}
		return std::format("Function: {} ({:#x})", dartFn->FullName(), dartFn->Address());
	}
	case dart::kClosureCid: {
		// TODO: show owner
		const auto& closure = dart::Closure::Cast(obj);
		if (!app.functions.contains(closure.entry_point() - app.base())) {
			std::cout << std::format("[!] missing closure at {:#x}\n", closure.entry_point() - app.base());
		}
		//RELEASE_ASSERT(app.functions.contains(closure.entry_point() - app.base()));
		return std::format("{} ({:#x})", closure.ToCString(), closure.entry_point());
	}
	case dart::kCodeCid: {
		const auto& code = dart::Code::Cast(obj);
		const auto ep = code.EntryPoint() - app.base();
		if (app.stubs.contains(ep)) {
			const auto stub = app.stubs[ep];
			return std::format("Stub: {} ({:#x})", stub->Name().c_str(), ep);
		}
		return std::format("Code: {} ({:#x})", code.ToCString(), ep);
	}
	case dart::kArrayCid:
	case dart::kImmutableArrayCid: {
		// Note: since Dart 3.7, Ojbect Pool is mutable. so, Array is used too
		// Objects in Object Pool immutable, so only immutable array is used for array
		// Most of no type arguments in Object Pool are Argument Descriptor
		const auto& arr = dart::Array::Cast(obj);
		const auto arr_len = arr.Length();
		const auto typeArg = app.typeDb->FindOrAdd(arr.GetTypeArguments());
		// without type arguments, assume it is argument descriptor. show it even simple form is true.
		if (simpleForm && typeArg->Length() > 0)
			return std::format("List{}({})", typeArg->ToString(), arr_len);

		std::ostringstream ss;
		if (arr_len > 0) {
			// in ImmutableList here, only Dart type (native type is not used)
			auto arrPtr = dart::Array::DataOf(arr.ptr());
			for (intptr_t i = 0; i < arr_len; i++) {
				if (i != 0)
					ss << ", ";

				if (arrPtr->IsHeapObject()) {
					obj = arrPtr->Decompress(app.heap_base());
					ss << ObjectToString(obj, simpleForm, nestedObj, depth + 1);
				}
				else {
					obj = arrPtr->DecompressSmi();
					ss << std::hex << std::showbase << dart::Smi::Cast(obj).Value();
				}
				arrPtr++;
			}
		}
		return std::format("List{}({}) [{}]", typeArg->ToString(), arr_len, ss.str());
	}
#ifdef HAS_RECORD_TYPE
	case dart::kRecordCid: {
		const auto& record = dart::Record::Cast(obj);
		std::ostringstream ss;
		const auto type = app.typeDb->FindOrAdd(DartGetRecordType(record));
		ss << "Record" << type->ToString() << " = (";
		auto& field = dart::Object::Handle();
		const auto num_fields = record.num_fields();
		for (intptr_t i = 0; i < num_fields; i++) {
			if (i != 0) ss << ", ";
			field = record.FieldAt(i);
			ss << ObjectToString(field, simpleForm, nestedObj, depth + 1);
		}
		ss << ")";
		return ss.str();
	}
#endif
	case dart::kTypeArgumentsCid:
		return "TypeArguments: " + app.typeDb->FindOrAdd(dart::TypeArguments::RawCast(obj.ptr()))->ToString();
	case dart::kTypeCid:
		return "Type: " + app.typeDb->FindOrAdd(dart::Type::RawCast(obj.ptr()))->ToString();
#ifdef HAS_RECORD_TYPE
	case dart::kRecordTypeCid:
		return "RecordType: " + app.typeDb->FindOrAdd(dart::RecordType::RawCast(obj.ptr()))->ToString();
#endif
	case dart::kTypeParameterCid:
		return "TypeParameter: " + app.typeDb->FindOrAdd(dart::TypeParameter::RawCast(obj.ptr()))->ToString();
	case dart::kFunctionTypeCid:
		return "FunctionType: " + app.typeDb->FindOrAdd(dart::FunctionType::RawCast(obj.ptr()))->ToString();
#ifdef HAS_TYPE_REF
	case dart::kTypeRefCid:
#endif
	case dart::kTypeParametersCid:
		// might be in a Type but not in Object Pool directly
		return std::format("{} (ptr: {:#x})", obj.ToCString(), (uint64_t)obj.ptr());
	case dart::kFieldCid: {
		const auto& field = dart::Field::Cast(obj);
		return std::format("{} (offset: {:#x})", field.ToCString(), field.TargetOffset());
	}
	case dart::kConstMapCid: {
		auto& map = dart::Map::Cast(obj);
		const auto typeArg = app.typeDb->FindOrAdd(map.GetTypeArguments());
		if (simpleForm)
			return std::format("Map{}({})", typeArg->ToString(), map.Length());

		std::ostringstream ss;
		std::string indent(depth * 2 + 2, ' ');
		ss << std::format("Map{}({}) {{\n", typeArg->ToString(), map.Length());
		dart::Map::Iterator iter(map);
		auto& key = dart::Object::Handle();
		auto& val = dart::Object::Handle();
		int cnt = 0;
		while (iter.MoveNext()) {
			if (cnt++) ss << ",\n";
			key = iter.CurrentKey();
			val = iter.CurrentValue();
			// key always be simple form
			ss << indent << ObjectToString(key, true, false, depth + 1) << ": " << ObjectToString(val, simpleForm, nestedObj, depth + 1);
		}
		if (cnt) ss << "\n";
		ss << std::string(depth * 2, ' ') << "}";
		return ss.str();
	}
	case dart::kConstSetCid: {
		auto& set = dart::Set::Cast(obj);
		const auto typeArg = app.typeDb->FindOrAdd(set.GetTypeArguments());
		if (simpleForm)
			return std::format("Set{}({})", typeArg->ToString(), set.Length());

		std::ostringstream ss;
		ss << std::format("Set{}({}) {{ ", typeArg->ToString(), set.Length());
		dart::Set::Iterator iter(set);
		auto& key = dart::Object::Handle();
		int cnt = 0;
		while (iter.MoveNext()) {
			if (cnt++)
				ss << ", ";
			key = iter.CurrentKey();
			ss << ObjectToString(key, simpleForm, nestedObj, depth + 1);
		}
		ss << " }";
		return ss.str();
	}
	case dart::kLibraryPrefixCid: {
		const auto& libPrefix = dart::LibraryPrefix::Cast(obj);
		const auto& name = dart::String::Handle(libPrefix.name());
		RELEASE_ASSERT(libPrefix.num_imports() == 1);
		// don't know what importer is
		//const auto& importer = dart::Library::Handle(libPrefix.importer());
		const auto& imports = dart::Array::Handle(libPrefix.imports());
		const auto& importObj = dart::Object::Handle(imports.At(0));
		RELEASE_ASSERT(importObj.GetClassId() == dart::kNamespaceCid);
		const auto& ns = dart::Namespace::Cast(importObj);
		const auto& lib = dart::Library::Handle(ns.target());
		const auto& libName = dart::String::Handle(lib.url());
		return std::format("LibraryPrefix: {}, target lib: {} ({})", name.ToCString(), libName.ToCString(), lib.toplevel_class().untag()->id());
	}
	case dart::kInt32x4Cid: {
		const auto& simd = dart::Int32x4::Cast(obj);
		return std::format("Int32x4: ({}, {}, {}, {})", simd.x(), simd.y(), simd.z(), simd.w());
	}
	case dart::kFloat32x4Cid: {
		const auto& simd = dart::Float32x4::Cast(obj);
		return std::format("Float32x4: ({}, {}, {}, {})", simd.x(), simd.y(), simd.z(), simd.w());
	}
	case dart::kFloat64x2Cid: {
		const auto& simd = dart::Float64x2::Cast(obj);
		return std::format("Float64x2: ({}, {})", simd.x(), simd.y());
	}
	case dart::kInstanceCid:
		return std::format("Obj!Object@{:x}", (uint32_t)(intptr_t)obj.ptr());
	// TODO: enum subclass
	}

	// many cids are instance. handling them after special classes.
	ASSERT(obj.IsInstance());

	if (cid < dart::kNumPredefinedCids) {
		FATAL("Unhandle internal class %s (%ld)", app.GetClass(cid)->Name().c_str(), cid);
	}

	// TODO: print library and package prefix
	knownObjectPtrs.insert((intptr_t)obj.ptr());
	return dumpInstance(obj, simpleForm, nestedObj, depth);
}

std::string DartDumper::dumpInstance(dart::Object& obj, bool simpleForm, bool nestedObj, int depth)
{
	auto dartCls = app.classes[obj.GetClassId()];
	ASSERT(dartCls->Id() >= dart::kNumPredefinedCids);

	std::string closeIndent(depth * 2, ' ');
	std::string indent(closeIndent.length() + 2, ' ');

	const auto ptr = dart::UntaggedObject::ToAddr(obj.ptr());
	DartType* dtype = app.typeDb->FindOrAdd(*dartCls, dart::Instance::Cast(obj));
	if (simpleForm || (!nestedObj && depth > 0)) {
		return std::format("Obj!{}@{:x}", dtype->ToString(), (uint32_t)(intptr_t)obj.ptr());
	}

	std::vector<DartClass*> parents;
	auto superCls = dartCls->Parent();
	while (superCls->Id() != dart::kInstanceCid) {
		parents.push_back(superCls);
		superCls = superCls->Parent();
	}

	std::ostringstream ss;
	int fieldCnt = 0;
	ss << std::format("Obj!{}@{:x} : {{\n", dtype->ToString(), (uint32_t)(intptr_t)obj.ptr());
	auto offset = dart::Instance::NextFieldOffset();
	for (auto parent : parents | std::views::reverse) {
		if (offset < parent->Size()) {
			// parent fields depth MUST increment by 2 because 1 is for "Super!..."
			auto txt = dumpInstanceFields(obj, *parent, ptr, offset, simpleForm, nestedObj, depth + 2);
			offset = parent->Size();
			if (!txt.empty()) {
				if (fieldCnt++)
					ss << ",\n";
				ss << indent << "Super!" << parent->FullName() << " : {\n";
				ss << txt << "\n";
				ss << indent << "}";
			}
		}
	}

	auto fieldTxt = dumpInstanceFields(obj, *dartCls, ptr, offset, simpleForm, nestedObj, depth + 1);
	if (!fieldTxt.empty()) {
		if (fieldCnt++)
			ss << ",\n";
		ss << fieldTxt;
	}
	if (fieldCnt)
		ss << "\n";
	ss << closeIndent << "}";

	return ss.str();
}

std::string DartDumper::dumpInstanceFields(dart::Object& obj, DartClass& dartCls, intptr_t ptr, intptr_t offset, bool simpleForm, bool nestedObj, int depth)
{
	std::stringstream ss;
	std::string indent(depth * 2, ' ');

	const auto bitmap = dartCls.UnboxedFieldsBitmap();
	while (offset < dartCls.Size()) {
		std::string txtField;
		// TODO: match the offset to field name if possible
		if (bitmap.Get(offset / dart::kCompressedWordSize)) {
			// AOT uses native integer if it is less than 31 bits (compressed pointer)
			// integer (4/8 bytes) or double (8 bytes)
			if (dart::kCompressedWordSize == 4)
				RELEASE_ASSERT(bitmap.Get((offset + dart::kCompressedWordSize) / dart::kCompressedWordSize));
			auto p = reinterpret_cast<uint64_t*>(ptr + offset);
			// it is rare to find integer that larger than 0x1000_0000_0000_0000
			if (*p <= 0x1000000000000000 || *p >= 0xffffffffffff0000) {
				txtField = std::format("off_{:x}: int({:#x})", offset, *p);
			}
			else {
				txtField = std::format("off_{:x}: double({})", offset, *((double*)p));
			}
			offset += dart::kCompressedWordSize;
		}
		else if (offset != dartCls.TypeArgumentsOffset()) {
			// compressed object ptr
			auto p = reinterpret_cast<dart::CompressedObjectPtr*>(ptr + offset);
			if (*p != dart::CompressedObjectPtr(nullptr)) {
				if (p->IsHeapObject()) {
					auto objPtr2 = p->Decompress(app.heap_base());
					if (objPtr2 != nullptr && objPtr2.GetClassId() != dart::kNullCid) {
						obj = objPtr2;
						if (simpleForm || objPtr2.GetClassId() < dart::kNumPredefinedCids)
							txtField = std::format("off_{:x}: {}", offset, ObjectToString(obj, simpleForm, nestedObj, depth));
						else
							txtField = std::format("off_{:x}_{}", offset, ObjectToString(obj, simpleForm, nestedObj, depth));
					}
				}
				else {
					obj = p->DecompressSmi();
					txtField = std::format("off_{:x}_Smi: {:#x}", offset, dart::Smi::Cast(obj).Value());
				}
			}
		}
		offset += dart::kCompressedWordSize;

		if (!txtField.empty()) {
			if (ss.tellp() != 0)
				ss << ",\n";
			ss << indent << txtField;
		}
	}

	return ss.str();
}

std::string DartDumper::getPoolObjectDescription(intptr_t offset, bool simpleForm)
{
	const auto& pool = app.GetObjectPool();
	intptr_t idx = dart::ObjectPool::IndexFromOffset(offset);
	auto objType = pool.TypeAt(idx);
	// see how the EntryType is handled from vm/object_service.cc - ObjectPool::PrintJSONImpl()
	if (objType == dart::ObjectPool::EntryType::kTaggedObject) {
		auto& obj = dart::Object::Handle(pool.ObjectAt(idx));
		if (obj.IsUnlinkedCall()) {
			// since Dart 3.10, target type might be kTaggedObject
			auto unlinkTargetType = pool.TypeAt(idx + 1);
			if (unlinkTargetType == dart::ObjectPool::EntryType::kImmediate) {
				const auto imm = pool.RawValueAt(idx + 1);
				auto dartFn = app.GetFunction(imm - app.base());
				if (dartFn != nullptr) {
					return std::format("[pp+{:#x}] UnlinkedCall: {:#x} - {}", offset, dartFn->Address(), dartFn->FullName().c_str());
				}
				else {
					return std::format("[pp+{:#x}] UnlinkedCall: {:#x} - [unknown function]", offset, imm - app.base());
				}
			}
			else {
				ASSERT(unlinkTargetType == dart::ObjectPool::EntryType::kTaggedObject);
				auto& obj2 = dart::Object::Handle(pool.ObjectAt(idx + 1));
				return std::format("[pp+{:#x}] UnlinkedCall: {}", offset, ObjectToString(obj2, simpleForm));
			}
		}
		return std::format("[pp+{:#x}] {}", offset, ObjectToString(obj, simpleForm));
	}
	else if (objType == dart::ObjectPool::EntryType::kImmediate) {
		dart::uword imm = pool.RawValueAt(idx);
		if (imm <= 0x1000000000000000 || imm >= 0xffffffffffff0000) {
			return std::format("[pp+{:#x}] IMM: {:#x}", offset, imm);
		}
		else {
			return std::format("[pp+{:#x}] IMM: double({}) from {:#x}", offset, *((double*)&imm), imm);
		}
	}
	else if (objType == dart::ObjectPool::EntryType::kNativeFunction) {
		auto pc = pool.RawValueAt(idx);
		uintptr_t start = 0;
		auto name = dart::NativeSymbolResolver::LookupSymbolName(pc, &start);
		if (name != NULL) {
			auto txt = std::format("[pp+{:#x}] NativeFn: {} at {:#x}", offset, name, pc);
			dart::NativeSymbolResolver::FreeSymbolName(name);
			return txt;
		}
		else {
			return std::format("[pp+{:#x}] NativeFn: [no name] at {:#x}", offset, pc);
		}
	}
	else {
		throw std::runtime_error(std::format("unknown pool object type: {}", (int)objType).c_str());
	}
}

void DartDumper::DumpObjectPool(const char* filename)
{
	std::ofstream of(filename);
	const auto& pool = app.GetObjectPool();
	intptr_t num = pool.Length();

	const auto& rawObj = pool.ptr()->untag();
	const auto raw_addr = dart::UntaggedObject::ToAddr(rawObj);
	of << std::format("pool heap offset: {:#x}\n", raw_addr - app.heap_base());

	for (intptr_t i = 0; i < num; i++) {
		// offset here is from ObjectPool pointer subtracted by kHeapObjectTag
		// add 1 to make the offset value same as offset in compiled code
		intptr_t offset = dart::ObjectPool::OffsetFromIndex(i);
		auto txt = getPoolObjectDescription(offset + 1, false);
		of << txt << "\n";
		if (txt.compare(txt.find(']'), 15, "] UnlinkedCall:") == 0)
			i++;
	}
}

void DartDumper::DumpObjects(const char* filename)
{
	std::ofstream of(filename);

	auto& obj = dart::Object::Handle();
	for (auto objPtr : knownObjectPtrs) {
		obj = dart::ObjectPtr(objPtr);
		const bool simpleForm = false;
		const bool nestedObj = true;
		of << dumpInstance(obj, simpleForm, nestedObj, 0);
		of << "\n\n";
	}
}
