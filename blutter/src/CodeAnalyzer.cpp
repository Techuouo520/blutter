#include "pch.h"
#include "CodeAnalyzer.h"
#include "DartApp.h"

#ifndef NO_CODE_ANALYSIS

AnalyzedFnData::AnalyzedFnData(DartApp& app, DartFunction& dartFn, AsmTexts asmTexts)
	: app(app), dartFn(dartFn), asmTexts(std::move(asmTexts))
{
}

void CodeAnalyzer::AnalyzeAll()
{
	Disassembler disasmer;

	for (auto lib : app.libs) {
		if (lib->isInternal)
			continue;
		for (auto cls : lib->classes) {
			for (auto dartFn : cls->Functions()) {
				if (dartFn->Size() == 0)
					continue;

				// start from PayloadAddress or Address?
				// the assemblies will be deleted after finish analysis because assembly with details consume too much memory
				auto asm_insns = disasmer.Disasm((uint8_t*)dartFn->MemAddress(), dartFn->Size(), dartFn->Address());

				dartFn->SetAnalyzedData(std::make_unique<AnalyzedFnData>(app, *dartFn, convertAsm(asm_insns)));

				asm2il(dartFn, asm_insns);
			}
		}
	}

	annotateClosureContexts();
}

void CodeAnalyzer::annotateClosureContexts()
{
	if (closureContexts.empty())
		return;

	const int64_t ctxVar0Offset = static_cast<int64_t>(dart::Context::variable_offset(0) - dart::kHeapObjectTag);
	const int64_t elemSize = static_cast<int64_t>(dart::kCompressedWordSize);

	for (auto lib : app.libs) {
		if (lib->isInternal)
			continue;
		for (auto cls : lib->classes) {
			for (auto dartFn : cls->Functions()) {
				auto* data = dartFn->GetAnalyzedData();
				if (!data)
					continue;
				auto ctxIt = closureContexts.find(dartFn->Address());
				if (ctxIt == closureContexts.end())
					continue;
				const auto& slotMap = ctxIt->second;
				for (const auto& acc : data->closureCtxAccesses) {
					if (acc.ilIndex >= data->il_insns.size())
						continue;
					auto slotIt = slotMap.find(acc.offset);
					if (slotIt == slotMap.end() || !slotIt->second.has_value() || slotIt->second->empty())
						continue;
					const std::string tag = "ctx." + *slotIt->second;
					auto* il = data->il_insns[acc.ilIndex].get();
					switch (il->Kind()) {
					case ILInstr::LoadArrayElement:
						static_cast<LoadArrayElementInstr*>(il)->SetComment(tag);
						break;
					case ILInstr::StoreArrayElement:
						static_cast<StoreArrayElementInstr*>(il)->SetComment(tag);
						break;
					case ILInstr::LoadField:
						static_cast<LoadFieldInstr*>(il)->SetComment(tag);
						break;
					case ILInstr::StoreField:
						static_cast<StoreFieldInstr*>(il)->SetComment(tag);
						break;
					default:
						break;
					}
				}
				for (auto& ilPtr : data->il_insns) {
					if (ilPtr->Kind() != ILInstr::Call)
						continue;
					auto* call = static_cast<CallInstr*>(ilPtr.get());
					if (call->FoldedExpr().empty())
						continue;
					std::string rewritten = RewriteClosureCtxExpr(call->FoldedExpr(), slotMap, ctxVar0Offset, elemSize);
					if (rewritten != call->FoldedExpr())
						call->SetFoldedExpr(std::move(rewritten), call->FoldedIsCallSummary(), call->FoldedTargetAddr());
				}
			}
		}
	}
}

#endif // NO_CODE_ANALYSIS

std::string FnParamInfo::ToString() const
{
	std::string txt = type ? type->ToString() : "dynamic";
	txt += ' ';
	txt += name.empty() ? "_" : name;
	if (val) {
		txt += " = ";
		txt += val->ToString();
	}
	if (valReg.IsSet() || localOffset) {
		txt += " /* ";
		if (paramReg.IsSet()) {
			txt += paramReg.Name();
			txt += " => ";
		}
		if (valReg.IsSet()) {
			txt += valReg.Name();
			if (localOffset)
				txt += ", ";
		}
		if (localOffset)
			txt += std::format("fp-{:#x}", -localOffset);
		txt += " */";
	}
	return txt;
}

std::string FnParamInfo::ToSignatureString() const
{
	std::string txt = type ? type->ToString() : "dynamic";
	txt += ' ';
	txt += name.empty() ? "_" : name;
	if (val) {
		txt += " = ";
		txt += val->ToString();
	}
	return txt;
}

FnParamInfo* FnParams::findValReg(A64::Register reg)
{
	for (auto& param : params) {
		if (param.valReg == reg) {
			return &param;
		}
	}
	return nullptr;
}

bool FnParams::movValReg(A64::Register dstReg, A64::Register srcReg)
{
	for (auto& param : params) {
		if (param.valReg == srcReg) {
			param.valReg = dstReg;
			return true;
		}
	}
	return false;
}

std::string FnParams::ToString() const
{
	std::string txt;
	for (int i = 0; i < params.size(); i++) {
		if (i != 0)
			txt += ", ";
		if (i == numFixedParam)
			txt += isNamedParam ? '{' : '[';

		txt += params[i].ToString();
	}

	if (numFixedParam < params.size())
		txt += isNamedParam ? '}' : ']';

	return txt;
}

std::string FnParams::ToSignatureString(bool skipThis) const
{
	std::string txt;
	size_t start = 0;
	if (skipThis && numFixedParam > 0 && !params.empty() && params[0].name == "this")
		start = 1;
	bool first = true;
	bool openedOptional = false;
	for (size_t i = start; i < params.size(); i++) {
		if (!first)
			txt += ", ";
		first = false;
		if (i == numFixedParam) {
			txt += isNamedParam ? '{' : '[';
			openedOptional = true;
		}
		txt += params[i].ToSignatureString();
	}
	if (openedOptional)
		txt += isNamedParam ? '}' : ']';
	return txt;
}
