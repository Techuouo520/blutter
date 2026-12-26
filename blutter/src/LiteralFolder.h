#pragma once
#include <cstdint>
#include <format>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

struct LiteralFoldConfig {
	int64_t arrayDataOffset;
	int64_t elementSize;
	int64_t smiTagSize;
	int64_t contextVar0Offset;
	int64_t growableDataOffset = -1;
	int64_t growableLengthOffset = -1;
	int64_t closureContextOffsetMin = -1;
	int64_t closureContextOffsetMax = -1;
	int64_t closureElementSize = 0;
};

struct CallArgsDesc {
	int64_t typeArgsLen = 0;
	int64_t count = 0;
	int64_t size = 0;
	int64_t positionalCount = 0;
	std::vector<std::pair<std::string, int64_t>> namedArgs;
};

struct FoldResult {
	std::string expr;
	bool isCallSummary = false;
	uint64_t targetAddr = 0;
};

struct ClosureContextCapture {
	uint64_t closureAddr = 0;
	std::map<uint32_t, std::string> slots;
};

struct ClosureContextAccess {
	size_t ilIndex = 0;
	uint32_t offset = 0;
};

// Maps closureAddr -> (ctxFieldOffset -> optional<label>; nullopt means conflicting captures).
using ClosureContextTable = std::unordered_map<uint64_t, std::unordered_map<uint32_t, std::optional<std::string>>>;

inline void MergeClosureContextCaptures(ClosureContextTable& table, const std::vector<ClosureContextCapture>& captures) {
	for (const auto& cap : captures) {
		if (cap.closureAddr == 0 || cap.slots.empty())
			continue;
		auto& dst = table[cap.closureAddr];
		for (const auto& [off, label] : cap.slots) {
			auto it = dst.find(off);
			if (it == dst.end()) {
				dst.emplace(off, label);
			}
			else if (it->second.has_value() && *it->second != label) {
				it->second = std::nullopt;
			}
		}
	}
}

inline std::string RewriteClosureCtxExpr(
	const std::string& expr,
	const std::unordered_map<uint32_t, std::optional<std::string>>& slotMap,
	int64_t contextVar0Offset,
	int64_t elementSize) {
	auto isHexDigit = [](unsigned char c) {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
	};
	auto replaceToken = [&](std::string& s, const std::string& needle, const std::string& repl, bool checkHexBoundary) {
		size_t pos = 0;
		while ((pos = s.find(needle, pos)) != std::string::npos) {
			const size_t end = pos + needle.size();
			if (checkHexBoundary && end < s.size() && isHexDigit(static_cast<unsigned char>(s[end]))) {
				pos = end;
				continue;
			}
			s.replace(pos, needle.size(), repl);
			pos += repl.size();
		}
	};

	std::string out = expr;
	for (const auto& [off, labelOpt] : slotMap) {
		if (!labelOpt.has_value() || labelOpt->empty())
			continue;
		const std::string repl = "ctx." + *labelOpt;
		replaceToken(out, std::format("ctx->field_{:x}", off), repl, true);
		const int64_t off64 = static_cast<int64_t>(off);
		if (elementSize > 0 && off64 >= contextVar0Offset && (off64 - contextVar0Offset) % elementSize == 0) {
			const int64_t idx = (off64 - contextVar0Offset) / elementSize;
			replaceToken(out, std::format("ctx[{}]", idx), repl, false);
		}
	}
	return out;
}

class LiteralFoldEngine {
public:
	static constexpr int kMaxFoldElements = 64;
	static constexpr int kMaxCallArgs = 16;
	static constexpr size_t kMaxClosureCtxPreview = 6;
	static constexpr int kRegR0 = 0;
	static constexpr int kRegR1 = 1;
	static constexpr int kRegR2 = 2;
	static constexpr int kRegR3 = 3;
	static constexpr int kRegR4 = 4;
	static constexpr int kRegLR = 30;

	explicit LiteralFoldEngine(LiteralFoldConfig cfg) : config(cfg) {}

	void ResetBlock() {
		regs.clear();
		fpSlots.clear();
		spSlots.clear();
	}

	void SetParamName(int reg, int64_t fpOffset, std::string name) {
		if (name.empty() || name == "_")
			return;
		if (fpOffset != 0)
			fpParamNames[fpOffset] = name;
		if (reg >= 0) {
			TrackedVal val;
			val.expr = std::move(name);
			regs[reg] = std::move(val);
		}
	}

	void SetClosureFunction(bool isClosure) {
		isClosureFn = isClosure;
	}

	void SetClosureContextRoot(int ctxReg, int64_t ctxFpOffset) {
		if (ctxFpOffset != 0) {
			closureCtxFpOffset = ctxFpOffset;
			hasSeenClosureCtx = true;
		}
		if (ctxReg >= 0) {
			TrackedVal val;
			val.expr = "ctx";
			val.isClosureCtx = true;
			regs[ctxReg] = std::move(val);
			hasSeenClosureCtx = true;
		}
	}

	void OnLoadValue(int dstReg, std::string expr, bool isStringLiteral = false, std::string rawString = {}, std::optional<int64_t> intVal = std::nullopt, uint64_t closureAddr = 0) {
		if (dstReg < 0)
			return;
		TrackedVal val;
		val.expr = std::move(expr);
		val.isStringLiteral = isStringLiteral;
		val.rawString = std::move(rawString);
		val.intVal = intVal;
		val.closureAddr = closureAddr;
		regs[dstReg] = std::move(val);
	}

	void OnLoadArgsDesc(int dstReg, std::string expr, CallArgsDesc desc) {
		if (dstReg < 0)
			return;
		TrackedVal val;
		val.expr = std::move(expr);
		val.argsDesc = std::move(desc);
		regs[dstReg] = std::move(val);
	}

	void OnLoadEmptyArray(int dstReg) {
		if (dstReg < 0)
			return;
		const int arrId = static_cast<int>(arrays.size());
		arrays.push_back(TrackedArray{ 0, {} });
		TrackedVal val;
		val.expr = "[]";
		val.arrayId = arrId;
		regs[dstReg] = std::move(val);
	}

	void OnMoveReg(int dstReg, int srcReg, const char* srcRegName) {
		if (dstReg < 0)
			return;
		auto it = regs.find(srcReg);
		if (it != regs.end()) {
			regs[dstReg] = it->second;
		}
		else {
			TrackedVal val;
			val.expr = srcRegName ? srcRegName : "";
			regs[dstReg] = std::move(val);
		}
	}

	void OnDecompressPointer(int reg) {
		(void)reg;
	}

	void OnBoxInt64(int dstReg, int srcReg, const char* srcRegName) {
		if (dstReg < 0)
			return;
		TrackedVal val = lookupReg(srcReg, srcRegName);
		val.arrayId = -1;
		val.growableId = -1;
		val.contextId = -1;
		val.isClosureCtx = false;
		val.isClosureSelfCandidate = false;
		val.isDoubleBox = false;
		regs[dstReg] = std::move(val);
	}

	void OnLoadInt32(int dstReg, int srcReg, const char* srcRegName) {
		if (dstReg < 0)
			return;
		TrackedVal val = lookupReg(srcReg, srcRegName);
		val.arrayId = -1;
		val.growableId = -1;
		val.contextId = -1;
		val.isClosureCtx = false;
		val.isClosureSelfCandidate = false;
		val.isDoubleBox = false;
		val.isStringLiteral = false;
		val.rawString.clear();
		val.intVal = std::nullopt;
		regs[dstReg] = std::move(val);
	}

	void OnAllocateObject(int dstReg, const std::string& className) {
		if (dstReg < 0)
			return;
		TrackedVal val;
		val.expr = className + "()";
		val.isDoubleBox = (className == "_Double");
		regs[dstReg] = std::move(val);
	}

	void OnLoadField(int dstReg, int objReg, const char* objRegName, uint32_t offset, size_t ilIndex = 0) {
		if (auto objIt = regs.find(objReg); objIt != regs.end()) {
			if (objIt->second.isClosureSelfCandidate && !hasSeenClosureCtx && isClosureContextOffset(offset)) {
				hasSeenClosureCtx = true;
				if (dstReg >= 0) {
					TrackedVal val;
					val.expr = "ctx";
					val.isClosureCtx = true;
					regs[dstReg] = std::move(val);
				}
				return;
			}
			if (objIt->second.isClosureCtx) {
				if (static_cast<int64_t>(offset) >= config.contextVar0Offset)
					closureCtxAccesses.push_back(ClosureContextAccess{ ilIndex, offset });
			}
		}
		if (dstReg < 0)
			return;
		TrackedVal base = lookupReg(objReg, objRegName);
		TrackedVal val;
		val.expr = std::format("{}->field_{:x}", base.expr, offset);
		regs[dstReg] = std::move(val);
	}

	void OnLoadArrayElement(int dstReg, int arrReg, const char* arrRegName, const std::string& idxText, std::optional<int64_t> idxImm = std::nullopt, size_t ilIndex = 0) {
		if (idxImm.has_value() && *idxImm >= 0) {
			if (auto arrIt = regs.find(arrReg); arrIt != regs.end() && arrIt->second.isClosureCtx) {
				const uint32_t off = static_cast<uint32_t>(config.contextVar0Offset + (*idxImm) * config.elementSize);
				closureCtxAccesses.push_back(ClosureContextAccess{ ilIndex, off });
			}
		}
		if (dstReg < 0)
			return;
		TrackedVal base = lookupReg(arrReg, arrRegName);
		TrackedVal val;
		val.expr = std::format("{}[{}]", base.expr, idxText);
		regs[dstReg] = std::move(val);
	}

	void OnLoadStaticField(int dstReg, uint32_t fieldOffset) {
		if (dstReg < 0)
			return;
		TrackedVal val;
		val.expr = std::format("static_{:x}", fieldOffset);
		regs[dstReg] = std::move(val);
	}

	void OnInitLateStaticField(int dstReg, const std::string& fieldName) {
		if (dstReg < 0)
			return;
		TrackedVal val;
		val.expr = fieldName;
		regs[dstReg] = std::move(val);
	}

	std::optional<std::string> OnStoreArrayElement(int arrReg, int64_t idx, int valReg, const char* valRegName, size_t ilIndex = 0) {
		if (idx < 0 || idx >= kMaxFoldElements)
			return std::nullopt;
		auto it = regs.find(arrReg);
		if (it == regs.end())
			return std::nullopt;
		if (it->second.growableId >= 0) {
			const int64_t off = config.arrayDataOffset + idx * config.elementSize;
			return handleGrowableStore(it->second.growableId, off, valReg);
		}
		if (it->second.arrayId >= 0) {
			const int arrId = it->second.arrayId;
			if (arrId < static_cast<int>(arrays.size()))
				arrays[arrId].elements[idx] = lookupReg(valReg, valRegName);
			return std::nullopt;
		}
		if (it->second.contextId >= 0) {
			const int ctxId = it->second.contextId;
			if (ctxId < static_cast<int>(contexts.size())) {
				const uint32_t off = static_cast<uint32_t>(config.contextVar0Offset + idx * config.elementSize);
				contexts[ctxId].slots[off] = lookupReg(valReg, valRegName).expr;
			}
			return std::nullopt;
		}
		if (it->second.isClosureCtx) {
			const uint32_t off = static_cast<uint32_t>(config.contextVar0Offset + idx * config.elementSize);
			closureCtxAccesses.push_back(ClosureContextAccess{ ilIndex, off });
		}
		return std::nullopt;
	}

	std::optional<std::string> OnStoreField(int objReg, uint32_t offset, int valReg, const char* valRegName, size_t ilIndex = 0) {
		auto it = regs.find(objReg);
		if (it == regs.end())
			return std::nullopt;
		if (it->second.growableId >= 0)
			return handleGrowableStore(it->second.growableId, static_cast<int64_t>(offset), valReg);
		if (it->second.arrayId >= 0) {
			const int64_t off = static_cast<int64_t>(offset);
			if (off >= config.arrayDataOffset && (off - config.arrayDataOffset) % config.elementSize == 0) {
				const int64_t idx = (off - config.arrayDataOffset) / config.elementSize;
				if (idx >= 0 && idx < kMaxFoldElements) {
					const int arrId = it->second.arrayId;
					if (arrId < static_cast<int>(arrays.size()))
						arrays[arrId].elements[idx] = lookupReg(valReg, valRegName);
				}
			}
			return std::nullopt;
		}
		if (it->second.contextId >= 0) {
			const int ctxId = it->second.contextId;
			if (ctxId < static_cast<int>(contexts.size()) && static_cast<int64_t>(offset) >= config.contextVar0Offset)
				contexts[ctxId].slots[offset] = lookupReg(valReg, valRegName).expr;
			return std::nullopt;
		}
		if (it->second.isClosureCtx) {
			if (static_cast<int64_t>(offset) >= config.contextVar0Offset)
				closureCtxAccesses.push_back(ClosureContextAccess{ ilIndex, offset });
			return std::nullopt;
		}
		if (it->second.isDoubleBox && offset == 7) {
			TrackedVal v = lookupReg(valReg, valRegName);
			it->second.expr = std::move(v.expr);
			it->second.isDoubleBox = false;
		}
		return std::nullopt;
	}

	void OnWriteBarrier() {
	}

	void OnStackStoreFp(int64_t fpOffset, int srcReg, const char* srcRegName) {
		TrackedVal val = lookupReg(srcReg, srcRegName);
		if (val.contextId >= 0)
			fpContextSlots[fpOffset] = val.contextId;
		else
			fpContextSlots.erase(fpOffset);
		if (val.arrayId >= 0)
			fpArraySlots[fpOffset] = val.arrayId;
		else
			fpArraySlots.erase(fpOffset);
		if (val.growableId >= 0)
			fpGrowableSlots[fpOffset] = val.growableId;
		else
			fpGrowableSlots.erase(fpOffset);
		if (closureCtxFpOffset.has_value() && *closureCtxFpOffset == fpOffset && !val.isClosureCtx)
			closureCtxFpOffset = std::nullopt;
		fpSlots[fpOffset] = std::move(val);
	}

	void OnStackLoadFp(int dstReg, int64_t fpOffset) {
		if (dstReg < 0)
			return;
		if (closureCtxFpOffset.has_value() && *closureCtxFpOffset == fpOffset) {
			TrackedVal val;
			val.expr = "ctx";
			val.isClosureCtx = true;
			regs[dstReg] = std::move(val);
			return;
		}
		auto it = fpSlots.find(fpOffset);
		if (it != fpSlots.end()) {
			regs[dstReg] = resolveVal(it->second);
			return;
		}
		if (auto ctxIt = fpContextSlots.find(fpOffset); ctxIt != fpContextSlots.end()) {
			TrackedVal val;
			val.expr = "ctx";
			val.contextId = ctxIt->second;
			regs[dstReg] = std::move(val);
			return;
		}
		if (auto gIt = fpGrowableSlots.find(fpOffset); gIt != fpGrowableSlots.end()) {
			TrackedVal val;
			val.expr = "[]";
			val.growableId = gIt->second;
			regs[dstReg] = resolveVal(std::move(val));
			return;
		}
		if (auto arrIt = fpArraySlots.find(fpOffset); arrIt != fpArraySlots.end()) {
			TrackedVal val;
			val.expr = "[]";
			val.arrayId = arrIt->second;
			regs[dstReg] = std::move(val);
			return;
		}
		if (auto paramIt = fpParamNames.find(fpOffset); paramIt != fpParamNames.end()) {
			TrackedVal val;
			val.expr = paramIt->second;
			regs[dstReg] = std::move(val);
			return;
		}
		TrackedVal val;
		val.expr = formatFpSlot(fpOffset);
		if (isClosureFn && !hasSeenClosureCtx && !hasSeenCall && fpOffset >= 0x10)
			val.isClosureSelfCandidate = true;
		regs[dstReg] = std::move(val);
	}

	void OnStackStoreSp(int64_t spOffset, int srcReg, const char* srcRegName) {
		spSlots[spOffset] = lookupReg(srcReg, srcRegName);
	}

	void OnStackLoadSp(int dstReg, int64_t spOffset) {
		if (dstReg < 0)
			return;
		auto it = spSlots.find(spOffset);
		if (it != spSlots.end())
			regs[dstReg] = it->second;
		else
			regs.erase(dstReg);
	}

	void OnClobberReg(int dstReg) {
		if (dstReg >= 0)
			regs.erase(dstReg);
	}

	void OnSpAdjust() {
		spSlots.clear();
	}

	std::optional<FoldResult> OnCall(const std::string& fnName, const std::string& fullName, uint64_t resumeAddr = 0) {
		hasSeenCall = true;
		if (isAwaitStub(fnName, fullName) || isAwaitWithTypeCheckStub(fnName, fullName)) {
			++awaitSeq;
			const std::string awaitedExpr = lookupReg(kRegR0, "r0").expr;
			std::string typeSuffix;
			if (isAwaitWithTypeCheckStub(fnName, fullName)) {
				if (auto r1It = regs.find(kRegR1); r1It != regs.end() && r1It->second.expr.size() >= 2 && r1It->second.expr.front() == '<' && r1It->second.expr.back() == '>')
					typeSuffix = r1It->second.expr;
			}
			const std::string shortExpr = std::format("await#{}{}({})", awaitSeq, typeSuffix, awaitedExpr);
			const std::string folded = (resumeAddr != 0)
				? std::format("{}  ; resume@{:#x}", shortExpr, resumeAddr)
				: shortExpr;
			clobberCallerSaved();
			TrackedVal val;
			val.expr = shortExpr;
			regs[kRegR0] = std::move(val);
			return FoldResult{ folded, true };
		}

		if (isYieldStub(fnName, fullName)) {
			++yieldSeq;
			const std::string yieldedExpr = lookupReg(kRegR0, "r0").expr;
			const std::string shortExpr = std::format("yield#{}({})", yieldSeq, yieldedExpr);
			const std::string folded = (resumeAddr != 0)
				? std::format("{}  ; resume@{:#x}", shortExpr, resumeAddr)
				: shortExpr;
			clobberCallerSaved();
			return FoldResult{ folded, true };
		}

		if (isReturnAsyncStub(fnName, fullName)) {
			std::string folded;
			if (fnName == "ReturnAsyncStar" || fullName == "ReturnAsyncStarStub") {
				folded = "return async*";
			}
			else {
				const std::string retExpr = lookupReg(kRegR0, "r0").expr;
				folded = std::format("return async {}", retExpr);
			}
			clobberCallerSaved();
			return FoldResult{ std::move(folded), true };
		}

		if (isAllocateGrowableArray(fnName, fullName)) {
			const int growableId = static_cast<int>(growables.size());
			growables.push_back(TrackedGrowable{});
			clobberCallerSaved();
			TrackedVal listVal;
			listVal.expr = "[]";
			listVal.growableId = growableId;
			regs[kRegR0] = std::move(listVal);
			return std::nullopt;
		}

		if (isAllocateArray(fnName, fullName)) {
			int64_t expectedLen = -1;
			auto r2It = regs.find(kRegR2);
			if (r2It != regs.end() && r2It->second.intVal.has_value()) {
				const int64_t raw = *r2It->second.intVal;
				const int64_t smiMask = (1LL << config.smiTagSize) - 1;
				if (raw >= 0 && (raw & smiMask) == 0)
					expectedLen = raw >> config.smiTagSize;
			}
			const int arrId = static_cast<int>(arrays.size());
			arrays.push_back(TrackedArray{ expectedLen, {} });
			clobberCallerSaved();
			TrackedVal arrVal;
			arrVal.expr = "[]";
			arrVal.arrayId = arrId;
			regs[kRegR0] = std::move(arrVal);
			return std::nullopt;
		}

		if (isAllocateContext(fnName, fullName)) {
			const int ctxId = static_cast<int>(contexts.size());
			contexts.push_back(TrackedContext{});
			clobberCallerSaved();
			TrackedVal ctxVal;
			ctxVal.expr = "ctx";
			ctxVal.contextId = ctxId;
			regs[kRegR0] = std::move(ctxVal);
			return std::nullopt;
		}

		if (isMapFromLiteral(fnName, fullName)) {
			std::optional<std::string> folded = tryFoldMap();
			clobberCallerSaved();
			if (folded.has_value()) {
				TrackedVal val;
				val.expr = *folded;
				regs[kRegR0] = std::move(val);
				return FoldResult{ *folded, false };
			}
			return std::nullopt;
		}

		if (isStringInterpolate(fnName, fullName)) {
			std::optional<std::string> folded = tryFoldInterpolate();
			clobberCallerSaved();
			if (folded.has_value()) {
				TrackedVal val;
				val.expr = *folded;
				regs[kRegR0] = std::move(val);
				return FoldResult{ *folded, false };
			}
			return std::nullopt;
		}

		if (isStringInterpolateSingle(fnName, fullName)) {
			std::optional<std::string> folded = tryFoldInterpolateSingle();
			clobberCallerSaved();
			if (folded.has_value()) {
				TrackedVal val;
				val.expr = *folded;
				regs[kRegR0] = std::move(val);
				return FoldResult{ *folded, false };
			}
			return std::nullopt;
		}

		if (isAllocateClosure(fnName, fullName)) {
			uint64_t closureAddr = 0;
			std::string fallbackExpr = "<closure>";
			if (auto r1It = regs.find(kRegR1); r1It != regs.end()) {
				closureAddr = r1It->second.closureAddr;
				if (!r1It->second.expr.empty())
					fallbackExpr = r1It->second.expr;
			}
			int ctxId = -1;
			if (auto r2It = regs.find(kRegR2); r2It != regs.end() && r2It->second.contextId >= 0)
				ctxId = r2It->second.contextId;
			else if (auto r3It = regs.find(kRegR3); r3It != regs.end() && r3It->second.contextId >= 0)
				ctxId = r3It->second.contextId;

			std::optional<std::string> summary;
			if (closureAddr != 0) {
				if (ctxId >= 0 && ctxId < static_cast<int>(contexts.size()) && !contexts[ctxId].slots.empty()) {
					capturedClosures.push_back(ClosureContextCapture{ closureAddr, contexts[ctxId].slots });
					std::string ctxText;
					size_t shown = 0;
					for (const auto& [off, expr] : contexts[ctxId].slots) {
						if (shown > 0)
							ctxText += ", ";
						if (shown >= kMaxClosureCtxPreview) {
							ctxText += "...";
							break;
						}
						ctxText += std::format("{:#x}: {}", off, expr);
						++shown;
					}
					summary = std::format("closure@{:#x}(ctx: {{{}}})", closureAddr, ctxText);
				}
				else {
					summary = std::format("closure@{:#x}()", closureAddr);
				}
			}

			clobberCallerSaved();
			TrackedVal val;
			val.expr = summary.has_value() ? *summary : std::move(fallbackExpr);
			regs[kRegR0] = std::move(val);
			if (summary.has_value())
				return FoldResult{ *summary, false, closureAddr };
			return std::nullopt;
		}

		std::optional<std::string> callSummary = tryFormatCallWithArgsDesc(fnName);
		clobberCallerSaved();
		if (!fnName.empty()) {
			TrackedVal val;
			val.expr = fnName + "()";
			regs[kRegR0] = std::move(val);
		}
		if (callSummary.has_value())
			return FoldResult{ std::move(*callSummary), true };
		return std::nullopt;
	}

	const std::vector<ClosureContextCapture>& CapturedClosures() const {
		return capturedClosures;
	}

	const std::vector<ClosureContextAccess>& ClosureCtxAccesses() const {
		return closureCtxAccesses;
	}

private:
	struct TrackedVal {
		std::string expr;
		bool isStringLiteral = false;
		std::string rawString;
		std::optional<int64_t> intVal;
		std::optional<CallArgsDesc> argsDesc;
		uint64_t closureAddr = 0;
		int arrayId = -1;
		int growableId = -1;
		int contextId = -1;
		bool isClosureCtx = false;
		bool isClosureSelfCandidate = false;
		bool isDoubleBox = false;
	};

	struct TrackedArray {
		int64_t expectedLen = -1;
		std::unordered_map<int64_t, TrackedVal> elements;
	};

	struct TrackedGrowable {
		int backingArrayId = -1;
		int64_t length = -1;
		bool emittedComment = false;
	};

	struct TrackedContext {
		std::map<uint32_t, std::string> slots;
	};

	bool isClosureContextOffset(uint32_t offset) const {
		const int64_t off = static_cast<int64_t>(offset);
		if (config.closureContextOffsetMin < 0 || config.closureContextOffsetMax < config.closureContextOffsetMin)
			return false;
		if (off < config.closureContextOffsetMin || off > config.closureContextOffsetMax)
			return false;
		if (config.closureElementSize > 0)
			return (off - config.closureContextOffsetMin) % config.closureElementSize == 0;
		return off == config.closureContextOffsetMin;
	}

	std::optional<std::string> formatGrowable(int growableId) const {
		if (growableId < 0 || growableId >= static_cast<int>(growables.size()))
			return std::nullopt;
		const auto& g = growables[growableId];
		if (g.length == 0)
			return std::string("[]");
		if (g.backingArrayId < 0 || g.backingArrayId >= static_cast<int>(arrays.size()))
			return std::nullopt;
		const auto& arr = arrays[g.backingArrayId];
		int64_t count = (g.length >= 0) ? g.length : arr.expectedLen;
		if (count < 0) {
			if (arr.elements.empty())
				return std::nullopt;
			int64_t maxIdx = -1;
			for (const auto& kv : arr.elements) {
				if (kv.first > maxIdx)
					maxIdx = kv.first;
			}
			count = maxIdx + 1;
		}
		if (count == 0)
			return std::string("[]");
		if (count < 0 || count > kMaxFoldElements || arr.elements.empty())
			return std::nullopt;
		std::string out = "[";
		for (int64_t i = 0; i < count; ++i) {
			if (i > 0)
				out += ", ";
			auto elIt = arr.elements.find(i);
			out += (elIt != arr.elements.end()) ? elIt->second.expr : "<?>";
		}
		out += "]";
		return out;
	}

	std::optional<std::string> handleGrowableStore(int growableId, int64_t offset, int valReg) {
		if (growableId < 0 || growableId >= static_cast<int>(growables.size()))
			return std::nullopt;
		auto& g = growables[growableId];
		auto valIt = regs.find(valReg);
		if (config.growableDataOffset >= 0 && offset == config.growableDataOffset) {
			if (valIt != regs.end() && valIt->second.arrayId >= 0)
				g.backingArrayId = valIt->second.arrayId;
		}
		else if (config.growableLengthOffset >= 0 && offset == config.growableLengthOffset) {
			if (valIt != regs.end() && valIt->second.intVal.has_value()) {
				const int64_t raw = *valIt->second.intVal;
				const int64_t smiMask = (1LL << config.smiTagSize) - 1;
				if (raw >= 0 && (raw & smiMask) == 0)
					g.length = raw >> config.smiTagSize;
			}
		}
		else {
			return std::nullopt;
		}
		if (g.length >= 0 && (g.length == 0 || g.backingArrayId >= 0) && !g.emittedComment) {
			if (auto listExpr = formatGrowable(growableId); listExpr.has_value()) {
				g.emittedComment = true;
				return "list = " + *listExpr;
			}
		}
		return std::nullopt;
	}

	TrackedVal resolveVal(TrackedVal val) const {
		if (val.growableId >= 0) {
			if (auto listExpr = formatGrowable(val.growableId); listExpr.has_value())
				val.expr = std::move(*listExpr);
		}
		return val;
	}

	TrackedVal lookupReg(int reg, const char* regName) const {
		auto it = regs.find(reg);
		if (it != regs.end() && !it->second.expr.empty())
			return resolveVal(it->second);
		TrackedVal val;
		val.expr = regName ? regName : "";
		return val;
	}

	void clobberCallerSaved() {
		for (int r = 0; r <= 17; ++r)
			regs.erase(r);
		regs.erase(kRegLR);
		for (int v = 32; v <= 39; ++v)
			regs.erase(v);
		for (int v = 48; v <= 63; ++v)
			regs.erase(v);
		spSlots.clear();
	}

	int resolveCallArrayId() const {
		auto spIt = spSlots.find(0);
		if (spIt != spSlots.end() && spIt->second.arrayId >= 0)
			return spIt->second.arrayId;
		auto r0It = regs.find(kRegR0);
		if (r0It != regs.end() && r0It->second.arrayId >= 0)
			return r0It->second.arrayId;
		return -1;
	}

	std::optional<int64_t> resolveArrayCount(const TrackedArray& arr) const {
		int64_t count = arr.expectedLen;
		if (count < 0) {
			if (arr.elements.empty())
				return std::nullopt;
			int64_t maxIdx = -1;
			for (const auto& kv : arr.elements) {
				if (kv.first > maxIdx)
					maxIdx = kv.first;
			}
			count = maxIdx + 1;
		}
		if (count < 0 || count > kMaxFoldElements)
			return std::nullopt;
		for (int64_t i = 0; i < count; ++i) {
			if (arr.elements.find(i) == arr.elements.end())
				return std::nullopt;
		}
		return count;
	}

	std::optional<std::string> tryFoldMap() const {
		const int arrId = resolveCallArrayId();
		if (arrId < 0 || arrId >= static_cast<int>(arrays.size()))
			return std::nullopt;
		const auto& arr = arrays[arrId];
		if (arr.expectedLen == 0)
			return std::string("{}");
		if (arr.elements.empty())
			return std::nullopt;
		int64_t count = arr.expectedLen;
		if (count < 0) {
			int64_t maxIdx = -1;
			for (const auto& kv : arr.elements) {
				if (kv.first > maxIdx)
					maxIdx = kv.first;
			}
			count = maxIdx + 1;
		}
		if (count <= 0 || count > kMaxFoldElements || (count & 1) != 0)
			return std::nullopt;
		std::string out = "{";
		for (int64_t i = 0; i < count; i += 2) {
			if (i > 0)
				out += ", ";
			auto kIt = arr.elements.find(i);
			auto vIt = arr.elements.find(i + 1);
			out += (kIt != arr.elements.end()) ? kIt->second.expr : "<?>";
			out += ": ";
			out += (vIt != arr.elements.end()) ? vIt->second.expr : "<?>";
		}
		out += "}";
		return out;
	}

	std::optional<std::string> tryFoldInterpolate() const {
		const int arrId = resolveCallArrayId();
		if (arrId < 0 || arrId >= static_cast<int>(arrays.size()))
			return std::nullopt;
		const auto& arr = arrays[arrId];
		if (arr.elements.empty())
			return std::nullopt;
		int64_t count = arr.expectedLen;
		if (count < 0) {
			int64_t maxIdx = -1;
			for (const auto& kv : arr.elements) {
				if (kv.first > maxIdx)
					maxIdx = kv.first;
			}
			count = maxIdx + 1;
		}
		if (count <= 0 || count > kMaxFoldElements)
			return std::nullopt;
		std::string out = "\"";
		for (int64_t i = 0; i < count; ++i) {
			auto elIt = arr.elements.find(i);
			if (elIt == arr.elements.end()) {
				out += "<?>";
				continue;
			}
			const auto& el = elIt->second;
			if (el.isStringLiteral) {
				out += escapeLiteralPiece(el.rawString);
			}
			else {
				out += "${";
				out += el.expr;
				out += "}";
			}
		}
		out += "\"";
		return out;
	}

	std::optional<std::string> tryFoldInterpolateSingle() const {
		const TrackedVal* arg = nullptr;
		if (auto spIt = spSlots.find(0); spIt != spSlots.end() && !spIt->second.expr.empty())
			arg = &spIt->second;
		else if (auto r0It = regs.find(kRegR0); r0It != regs.end() && !r0It->second.expr.empty())
			arg = &r0It->second;
		if (arg == nullptr)
			return std::nullopt;
		if (arg->isStringLiteral)
			return arg->expr;
		return std::format("\"${{{}}}\"", arg->expr);
	}

	std::optional<std::string> tryFormatCallWithArgsDesc(const std::string& fnName) const {
		if (fnName.empty())
			return std::nullopt;
		auto r4It = regs.find(kRegR4);
		if (r4It == regs.end() || !r4It->second.argsDesc.has_value())
			return std::nullopt;
		const auto& desc = *r4It->second.argsDesc;
		if (desc.typeArgsLen < 0 || desc.typeArgsLen > 8 || desc.count <= 0 || desc.count > kMaxCallArgs)
			return std::nullopt;
		if (desc.size < 0 || desc.size > desc.count)
			return std::nullopt;
		const int64_t regArgCount = desc.count - desc.size;
		if (regArgCount < 0 || regArgCount > 3)
			return std::nullopt;
		if (desc.positionalCount < 0 || desc.positionalCount > desc.count)
			return std::nullopt;

		std::vector<std::string> argExprs(static_cast<size_t>(desc.count));
		bool hasTrackedArg = false;
		for (int64_t pos = 0; pos < desc.count; ++pos) {
			if (pos < regArgCount) {
				const int reg = static_cast<int>(1 + pos);
				auto it = regs.find(reg);
				if (it != regs.end() && !it->second.expr.empty()) {
					argExprs[static_cast<size_t>(pos)] = resolveVal(it->second).expr;
					hasTrackedArg = true;
				}
				else {
					argExprs[static_cast<size_t>(pos)] = std::format("r{}", reg);
				}
			}
			else {
				const int64_t spOff = (desc.count - 1 - pos) * 8;
				auto it = spSlots.find(spOff);
				if (it != spSlots.end() && !it->second.expr.empty()) {
					argExprs[static_cast<size_t>(pos)] = resolveVal(it->second).expr;
					hasTrackedArg = true;
				}
				else {
					argExprs[static_cast<size_t>(pos)] = "?";
				}
			}
		}
		if (!hasTrackedArg)
			return std::nullopt;
		if (desc.count == 1 && desc.namedArgs.empty() && argExprs[0] == fnName + "()")
			return std::nullopt;

		std::string typeArgsSuffix;
		if (desc.typeArgsLen > 0) {
			auto taIt = spSlots.find(desc.size * 8);
			if (taIt != spSlots.end() && taIt->second.expr.size() >= 2 && taIt->second.expr.front() == '<' && taIt->second.expr.back() == '>')
				typeArgsSuffix = taIt->second.expr;
		}

		std::string out = fnName + typeArgsSuffix + "(";
		bool first = true;
		for (int64_t i = 0; i < desc.positionalCount; ++i) {
			if (!first)
				out += ", ";
			first = false;
			out += argExprs[static_cast<size_t>(i)];
		}
		for (const auto& [name, pos] : desc.namedArgs) {
			if (pos < 0 || pos >= desc.count)
				return std::nullopt;
			if (!first)
				out += ", ";
			first = false;
			out += name;
			out += ": ";
			out += argExprs[static_cast<size_t>(pos)];
		}
		out += ")";
		return out;
	}

	static std::string escapeLiteralPiece(const std::string& raw) {
		std::string out;
		out.reserve(raw.size());
		for (unsigned char ch : raw) {
			switch (ch) {
			case '\\': out += "\\\\"; break;
			case '"': out += "\\\""; break;
			case '\n': out += "\\n"; break;
			case '\r': out += "\\r"; break;
			case '\t': out += "\\t"; break;
			default: out.push_back(static_cast<char>(ch)); break;
			}
		}
		return out;
	}

	static std::string formatFpSlot(int64_t offset) {
		if (offset < 0)
			return std::format("[fp-{:#x}]", -offset);
		return std::format("[fp+{:#x}]", offset);
	}

	static bool isAwaitStub(const std::string& fnName, const std::string& fullName) {
		return fnName == "Await" || fullName == "AwaitStub";
	}

	static bool isAwaitWithTypeCheckStub(const std::string& fnName, const std::string& fullName) {
		return fnName == "AwaitWithTypeCheck" || fullName == "AwaitWithTypeCheckStub";
	}

	static bool isYieldStub(const std::string& fnName, const std::string& fullName) {
		return fnName == "YieldAsyncStar" || fullName == "YieldAsyncStarStub"
			|| fnName == "SuspendSyncStarAtYield" || fullName == "SuspendSyncStarAtYieldStub";
	}

	static bool isReturnAsyncStub(const std::string& fnName, const std::string& fullName) {
		return fnName == "ReturnAsync" || fnName == "ReturnAsyncNotFuture" || fnName == "ReturnAsyncStar"
			|| fullName == "ReturnAsyncStub" || fullName == "ReturnAsyncNotFutureStub" || fullName == "ReturnAsyncStarStub";
	}

	static bool isAllocateGrowableArray(const std::string& fnName, const std::string& fullName) {
		return fnName == "AllocateGrowableArray" || fullName.find("AllocateGrowableArray") != std::string::npos;
	}

	static bool isAllocateArray(const std::string& fnName, const std::string& fullName) {
		return fnName == "AllocateArray" || fullName.find("AllocateArray") != std::string::npos;
	}

	static bool isAllocateContext(const std::string& fnName, const std::string& fullName) {
		return fnName == "AllocateContext" || fullName.find("AllocateContext") != std::string::npos;
	}

	static bool isAllocateClosure(const std::string& fnName, const std::string& fullName) {
		return fnName == "AllocateClosure" || fullName.find("AllocateClosure") != std::string::npos;
	}

	static bool isMapFromLiteral(const std::string& fnName, const std::string& fullName) {
		return fnName == "Map._fromLiteral" || fnName == "_fromLiteral" || fullName.ends_with("._fromLiteral");
	}

	static bool isStringInterpolate(const std::string& fnName, const std::string& fullName) {
		return fnName == "_interpolate" || fullName.ends_with("::_interpolate");
	}

	static bool isStringInterpolateSingle(const std::string& fnName, const std::string& fullName) {
		return fnName == "_interpolateSingle" || fullName.ends_with("::_interpolateSingle");
	}

	LiteralFoldConfig config;
	std::unordered_map<int, TrackedVal> regs;
	std::unordered_map<int64_t, TrackedVal> fpSlots;
	std::unordered_map<int64_t, TrackedVal> spSlots;
	std::unordered_map<int64_t, std::string> fpParamNames;
	std::unordered_map<int64_t, int> fpContextSlots;
	std::unordered_map<int64_t, int> fpArraySlots;
	std::unordered_map<int64_t, int> fpGrowableSlots;
	std::optional<int64_t> closureCtxFpOffset;
	bool isClosureFn = false;
	bool hasSeenClosureCtx = false;
	bool hasSeenCall = false;
	int awaitSeq = 0;
	int yieldSeq = 0;
	std::vector<TrackedArray> arrays;
	std::vector<TrackedGrowable> growables;
	std::vector<TrackedContext> contexts;
	std::vector<ClosureContextCapture> capturedClosures;
	std::vector<ClosureContextAccess> closureCtxAccesses;
};
