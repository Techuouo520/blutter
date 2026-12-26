#include "LiteralFolder.h"
#include <cstdio>
#include <cstdlib>
#include <string>

static void expectEq(const std::optional<FoldResult>& got, const std::string& want, bool wantCallSummary, const char* label) {
	if (!got.has_value() || got->expr != want || got->isCallSummary != wantCallSummary) {
		std::fprintf(stderr, "FAIL %s: got=%s (call=%d) want=%s (call=%d)\n", label,
			got.has_value() ? got->expr.c_str() : "<nullopt>",
			got.has_value() ? (got->isCallSummary ? 1 : 0) : -1,
			want.c_str(), wantCallSummary ? 1 : 0);
		std::exit(1);
	}
}

static void expectNone(const std::optional<FoldResult>& got, const char* label) {
	if (got.has_value()) {
		std::fprintf(stderr, "FAIL %s: expected <nullopt>, got=%s\n", label, got->expr.c_str());
		std::exit(1);
	}
}

static void expectTrue(bool cond, const char* label) {
	if (!cond) {
		std::fprintf(stderr, "FAIL %s\n", label);
		std::exit(1);
	}
}

static void testMapCompressedWithBoxAndBarrier() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnLoadValue(2, "8", false, {}, 8); // Smi 4 elements
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnLoadValue(16, "\"playListId\"", true, "playListId");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnBoxInt64(3, 1, "r1");
	eng.OnStoreField(0, 0x13, 3, "r3");
	eng.OnWriteBarrier();
	eng.OnLoadValue(16, "\"musicIdList\"", true, "musicIdList");
	eng.OnStoreField(0, 0x17, 16, "r16");
	eng.OnStoreField(0, 0x1b, 2, "r2");
	eng.OnStackStoreSp(0, 0, "r0");
	auto res = eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral");
	expectEq(res, "{\"playListId\": r1, \"musicIdList\": r2}", false, "map_compressed");
}

static void testMapUncompressedOffsets() {
	LiteralFoldEngine eng({ 0x17, 8, 1, 0x17 });
	eng.OnLoadValue(2, "4", false, {}, 4); // Smi 2 elements
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnLoadValue(16, "\"k\"", true, "k");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnLoadValue(1, "42", false, {}, 42);
	eng.OnStoreField(0, 0x1f, 1, "r1");
	eng.OnStackStoreSp(0, 0, "r0");
	auto res = eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral");
	expectEq(res, "{\"k\": 42}", false, "map_uncompressed");
}

static void testMapWithSpillAndClosures() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnLoadValue(2, "4", false, {}, 4);
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnStackStoreFp(-0x18, 0, "r0");
	eng.OnLoadValue(16, "\"route\"", true, "route");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnLoadValue(1, "Function '<anonymous closure>': static.", false, {}, std::nullopt, 0x10d2dc4);
	eng.OnCall("AllocateClosure", "AllocateClosureStub");
	eng.OnStackLoadFp(1, -0x18);
	eng.OnStoreArrayElement(1, 1, 0, "r0");
	eng.OnStackLoadFp(30, -0x18);
	eng.OnStackStoreSp(0, 30, "lr");
	auto res = eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral");
	expectEq(res, "{\"route\": closure@0x10d2dc4()}", false, "map_spill_closure");
}

static void testStringInterpolateAndNestedMap() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnLoadValue(2, "6", false, {}, 6); // 3 pieces
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnLoadValue(16, "\"service/playlist/\"", true, "service/playlist/");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnStackLoadFp(1, -0x40);
	eng.OnStoreField(0, 0x13, 1, "r1");
	eng.OnLoadValue(16, "\"?a=\\\"1\\\"\"", true, "?a=\"1\"");
	eng.OnStoreField(0, 0x17, 16, "r16");
	eng.OnStackStoreSp(0, 0, "r0");
	auto url = eng.OnCall("_interpolate", "[dart:core] _StringBase::_interpolate");
	expectEq(url, "\"service/playlist/${[fp-0x40]}?a=\\\"1\\\"\"", false, "interpolate");

	eng.OnStackStoreFp(-0x10, 0, "r0");
	eng.OnLoadValue(2, "4", false, {}, 4);
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnLoadValue(16, "\"url\"", true, "url");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnStackLoadFp(3, -0x10);
	eng.OnStoreField(0, 0x13, 3, "r3");
	eng.OnStackStoreSp(0, 0, "r0");
	auto outer = eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral");
	expectEq(outer, "{\"url\": \"service/playlist/${[fp-0x40]}?a=\\\"1\\\"\"}", false, "nested_interpolate_in_map");
}

static void testInterpolateSingleInMap() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnLoadValue(2, "4", false, {}, 4);
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnStackStoreFp(-0x08, 0, "r0");
	eng.OnLoadValue(16, "\"key1\"", true, "key1");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnLoadStaticField(0, 0x890);
	eng.OnLoadField(2, 0, "r0", 0x47);
	eng.OnStackStoreSp(0, 2, "r2");
	auto single = eng.OnCall("_interpolateSingle", "[dart:core] _StringBase::_interpolateSingle");
	expectEq(single, "\"${static_890->field_47}\"", false, "interpolate_single");

	eng.OnStackLoadFp(1, -0x08);
	eng.OnStoreArrayElement(1, 1, 0, "r0");
	eng.OnStackStoreSp(0, 1, "r1");
	auto mapRes = eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral");
	expectEq(mapRes, "{\"key1\": \"${static_890->field_47}\"}", false, "interpolate_single_in_map");
}

static void testCallArgsDescWithMapAndNamedArgs() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnLoadValue(2, "4", false, {}, 4);
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnLoadValue(16, "\"playlistIds\"", true, "playlistIds");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnStoreField(0, 0x13, 1, "r1");
	eng.OnStackStoreSp(0, 0, "r0");
	eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral");
	eng.OnStackStoreFp(-0x20, 0, "r0");

	eng.OnCall("HttpUtils", "AllocateHttpUtilsStub");
	eng.OnMoveReg(1, 0, "r0");
	eng.OnStackStoreFp(-0x10, 0, "r0");
	CallArgsDesc ctorDesc{ 0, 1, 0, 1, {} };
	eng.OnLoadArgsDesc(4, "const [0, 0x1, 0, 0x1, null]", ctorDesc);
	expectNone(eng.OnCall("HttpUtils", "[package:app/http.dart] HttpUtils::HttpUtils"), "skip_redundant_ctor");

	eng.OnLoadValue(16, "\"delete\"", true, "delete");
	eng.OnStackStoreSp(8, 16, "r16");
	eng.OnStackLoadFp(16, -0x20);
	eng.OnStackStoreSp(0, 16, "r16");
	eng.OnStackLoadFp(1, -0x10);
	eng.OnLoadValue(2, "\"service/playlist\"", true, "service/playlist");
	CallArgsDesc reqDesc{ 0, 4, 2, 2, { { "data", 3 }, { "method", 2 } } };
	eng.OnLoadArgsDesc(4, "const [0, 0x4, 0x2, 0x2, data, 0x3, method, 0x2, null]", reqDesc);
	auto req = eng.OnCall("request", "[package:app/http.dart] HttpUtils::request");
	expectEq(req, "request(HttpUtils(), \"service/playlist\", data: {\"playlistIds\": r1}, method: \"delete\")", true, "http_request_summary");
}

static void testClosureContextCaptureAndAccess() {
	LiteralFoldEngine outer({ 0x0f, 4, 1, 0x0f });
	outer.SetParamName(1, -0x18, "this");
	outer.SetParamName(0, -0x10, "initRequest");
	outer.OnCall("AllocateContext", "AllocateContextStub");
	outer.OnMoveReg(2, 0, "r0");
	outer.OnStackStoreFp(-0x20, 2, "r2");
	outer.OnStackLoadFp(1, -0x18);
	outer.OnStoreArrayElement(2, 0, 1, "r1");
	outer.OnStackLoadFp(0, -0x10);
	outer.OnStoreField(2, 0x13, 0, "r0");

	// Context slot survives across a branch boundary.
	outer.ResetBlock();
	outer.OnStackLoadFp(2, -0x20);
	outer.OnLoadValue(1, "Function '<anonymous closure>':.", false, {}, std::nullopt, 0xd3ec7c);
	auto closureRes = outer.OnCall("AllocateClosure", "AllocateClosureStub");
	expectEq(closureRes, "closure@0xd3ec7c(ctx: {0xf: this, 0x13: initRequest})", false, "allocate_closure_ctx");
	expectTrue(closureRes->targetAddr == 0xd3ec7c, "allocate_closure_target_addr");
	expectTrue(outer.CapturedClosures().size() == 1, "captured_closures_count");

	ClosureContextTable table;
	MergeClosureContextCaptures(table, outer.CapturedClosures());
	expectTrue(table[0xd3ec7c][0x0f].has_value() && *table[0xd3ec7c][0x0f] == "this", "ctx_slot_0f");
	expectTrue(table[0xd3ec7c][0x13].has_value() && *table[0xd3ec7c][0x13] == "initRequest", "ctx_slot_13");

	// Conflicting capture clears only the conflicting slot.
	std::vector<ClosureContextCapture> conflict = {
		{ 0xd3ec7c, { { 0x0f, "this" }, { 0x13, "otherVar" } } }
	};
	MergeClosureContextCaptures(table, conflict);
	expectTrue(table[0xd3ec7c][0x0f].has_value() && *table[0xd3ec7c][0x0f] == "this", "ctx_slot_0f_preserved");
	expectTrue(!table[0xd3ec7c][0x13].has_value(), "ctx_slot_13_conflicted");

	// Closure body accesses context after a branch.
	LiteralFoldEngine inner({ 0x0f, 4, 1, 0x0f });
	inner.SetClosureContextRoot(3, -0x10);
	inner.ResetBlock();
	inner.OnStackLoadFp(3, -0x10);
	inner.OnLoadArrayElement(4, 3, "r3", "0", 0, 12);
	inner.OnLoadField(5, 3, "r3", 0x13, 15);
	expectTrue(inner.ClosureCtxAccesses().size() == 2, "inner_ctx_accesses_count");
	expectTrue(inner.ClosureCtxAccesses()[0].ilIndex == 12 && inner.ClosureCtxAccesses()[0].offset == 0x0f, "inner_ctx_access_0");
	expectTrue(inner.ClosureCtxAccesses()[1].ilIndex == 15 && inner.ClosureCtxAccesses()[1].offset == 0x13, "inner_ctx_access_1");
}

static void testDoubleBoxPropagation() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnLoadValue(2, "4", false, {}, 4);
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnLoadValue(16, "\"width\"", true, "width");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnStackLoadFp(2, 0x10);
	eng.OnLoadArrayElement(32, 2, "r2", "0"); // d0 = [fp+0x10][0]
	eng.OnAllocateObject(3, "_Double");
	eng.OnStoreField(3, 7, 32, "d0");
	eng.OnStoreField(0, 0x13, 3, "r3");
	eng.OnStackStoreSp(0, 0, "r0");
	auto res = eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral");
	expectEq(res, "{\"width\": [fp+0x10][0]}", false, "double_box");
}

static void testInvalidationOnBranchAndIncomplete() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnLoadValue(2, "4", false, {}, 4);
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnLoadValue(16, "\"k\"", true, "k");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnStoreField(0, 0x13, 1, "r1");
	eng.ResetBlock();
	eng.OnStackStoreSp(0, 0, "r0");
	expectNone(eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral"), "branch_reset");

	eng.OnLoadValue(2, "8", false, {}, 8); // expects 4 slots, 2 populated
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnLoadValue(16, "\"k\"", true, "k");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnStoreField(0, 0x13, 1, "r1");
	eng.OnStackStoreSp(0, 0, "r0");
	expectEq(eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral"), "{\"k\": r1, <?>: <?>}", false, "partial_map");

	eng.OnLoadEmptyArray(16);
	eng.OnStackStoreSp(0, 16, "r16");
	expectEq(eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral"), "{}", false, "empty_array_map");
}

static void testInterpolateAcrossBranchAndMissingSlot() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnLoadValue(2, "6", false, {}, 6); // 3 slots
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnStackStoreFp(-0x20, 0, "r0");
	eng.OnLoadValue(16, "\"{\\\"type\\\":\\\"\"", true, "{\"type\":\"");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.ResetBlock(); // branch skips writing slot 1
	eng.OnStackLoadFp(0, -0x20);
	eng.OnLoadValue(16, "\"\\\",\\\"libFlag\\\":\\\"1\\\"}\"", true, "\",\"libFlag\":\"1\"}");
	eng.OnStoreField(0, 0x17, 16, "r16");
	eng.OnStackStoreSp(0, 0, "r0");
	auto res = eng.OnCall("_interpolate", "[dart:core] _StringBase::_interpolate");
	expectEq(res, "\"{\\\"type\\\":\\\"<?>\\\",\\\"libFlag\\\":\\\"1\\\"}\"", false, "interpolate_partial_branch");
}

static void testGenericCallArgsDesc() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnCall("request", "[package:app/http.dart] HttpUtils::request");
	eng.OnStackStoreFp(-0x10, 0, "r0");
	eng.OnLoadValue(1, "Function '<anonymous closure>':.", false, {}, std::nullopt, 0xb8f0c4);
	eng.OnCall("AllocateClosure", "AllocateClosureStub");
	eng.OnLoadValue(16, "<Null?>", false);
	eng.OnStackLoadFp(30, -0x10);
	eng.OnStackStoreSp(8, 30, "lr");
	eng.OnStackStoreSp(16, 16, "r16");
	eng.OnStackStoreSp(0, 0, "r0");
	CallArgsDesc thenDesc{ 1, 2, 2, 2, {} };
	eng.OnLoadArgsDesc(4, "const [0x1, 0x2, 0x2, 0x2, null]", thenDesc);
	auto res = eng.OnCall("then", "[dart:async] _Future::then");
	expectEq(res, "then<Null?>(request(), closure@0xb8f0c4())", true, "generic_then_call");
}

static void testRewriteClosureCtxExpr() {
	std::unordered_map<uint32_t, std::optional<std::string>> slotMap;
	slotMap[0x0f] = "this";
	slotMap[0x13] = "currentDur";
	const std::string in = "{\"dur\": ctx->field_13, \"other\": ctx->field_130, \"self\": ctx[0]}";
	const std::string got = RewriteClosureCtxExpr(in, slotMap, 0x0f, 4);
	const std::string want = "{\"dur\": ctx.currentDur, \"other\": ctx->field_130, \"self\": ctx.this}";
	expectTrue(got == want, "rewrite_closure_ctx_expr");
}

static void testClosure314ContextCaptureAndBody() {
	LiteralFoldConfig cfg{ 0x0f, 4, 1, 0x0f, 0x0f, 0x0b, 0x1f, 0x2b, 4 };
	LiteralFoldEngine outer(cfg);
	outer.SetParamName(1, -0x10, "this");
	outer.OnCall("AllocateContext", "AllocateContextStub");
	outer.OnMoveReg(2, 0, "r0");
	outer.OnStackStoreFp(-0x20, 2, "r2");
	outer.OnStackLoadFp(1, -0x10);
	outer.OnStoreArrayElement(2, 0, 1, "r1");

	// Dart 3.13/3.14 AllocateClosure1 passes length_and_flags in r2 and context in r3.
	outer.OnStackLoadFp(3, -0x20);
	outer.OnLoadValue(1, "Function '<anonymous closure>':.", false, {}, std::nullopt, 0x8e7ae8);
	outer.OnLoadValue(2, "64", false, {}, 64);
	auto closureRes = outer.OnCall("AllocateClosure1", "AllocateClosure1Stub");
	expectEq(closureRes, "closure@0x8e7ae8(ctx: {0xf: this})", false, "allocate_closure1_ctx_r3");
	expectTrue(outer.CapturedClosures().size() == 1, "captured_closures_314_count");

	// Short closure body without SetupParameters: ldr x0, [fp, #0x10]; ldur w1, [x0, #0x1f]; ldur w0, [x1, #0xf].
	LiteralFoldEngine inner(cfg);
	inner.SetClosureFunction(true);
	inner.OnStackLoadFp(0, 0x10);
	inner.OnLoadField(1, 0, "r0", 0x1f, 2);
	inner.OnLoadArrayElement(0, 1, "r1", "0", 0, 5);
	expectTrue(inner.ClosureCtxAccesses().size() == 1, "inner_314_ctx_access_count");
	expectTrue(inner.ClosureCtxAccesses()[0].ilIndex == 5 && inner.ClosureCtxAccesses()[0].offset == 0x0f, "inner_314_ctx_access_slot");
}

static void testGrowableListFoldAndMapPropagation() {
	LiteralFoldConfig cfg{ 0x0f, 4, 1, 0x0f, 0x0f, 0x0b, 0x1f, 0x2b, 4 };
	LiteralFoldEngine eng(cfg);
	// Build backing array [101, 202]
	eng.OnLoadValue(2, "4", false, {}, 4);
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnStackStoreFp(-0x18, 0, "r0");
	eng.OnLoadValue(16, "101", false, {}, 101);
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnLoadValue(16, "202", false, {}, 202);
	eng.OnStoreField(0, 0x13, 16, "r16");

	// AllocateGrowableArray -> spill BEFORE data/length stores -> attach backing array & Smi length
	eng.OnCall("AllocateGrowableArray", "AllocateGrowableArrayStub");
	eng.OnMoveReg(1, 0, "r0");
	eng.OnStackStoreFp(-0x20, 1, "r1");
	eng.OnStackLoadFp(0, -0x18);
	auto cmt1 = eng.OnStoreArrayElement(1, 0, 0, "r0");
	expectTrue(!cmt1.has_value(), "growable_data_before_length_no_comment");
	eng.OnLoadValue(2, "4", false, {}, 4); // Smi 2
	auto cmt2 = eng.OnStoreField(1, 0x0b, 2, "r2");
	expectTrue(cmt2.has_value() && *cmt2 == "list = [101, 202]", "growable_length_emits_list_comment");

	// Reload spilled growable list and store into Map._fromLiteral -> {"ids": [101, 202]}
	eng.OnLoadValue(2, "4", false, {}, 4);
	eng.OnCall("AllocateArray", "AllocateArrayStub");
	eng.OnLoadValue(16, "\"ids\"", true, "ids");
	eng.OnStoreArrayElement(0, 0, 16, "r16");
	eng.OnStackLoadFp(3, -0x20);
	eng.OnStoreField(0, 0x13, 3, "r3");
	eng.OnStackStoreSp(0, 0, "r0");
	auto mapRes = eng.OnCall("Map._fromLiteral", "[dart:core] Map::Map._fromLiteral");
	expectEq(mapRes, "{\"ids\": [101, 202]}", false, "growable_list_in_map");

	// Empty growable list via empty_array + length 0
	eng.OnCall("AllocateGrowableArray", "AllocateGrowableArrayStub");
	eng.OnMoveReg(1, 0, "r0");
	eng.OnLoadEmptyArray(0);
	eng.OnStoreArrayElement(1, 0, 0, "r0");
	eng.OnLoadValue(2, "0", false, {}, 0);
	auto emptyCmt = eng.OnStoreField(1, 0x0b, 2, "r2");
	expectTrue(emptyCmt.has_value() && *emptyCmt == "list = []", "growable_empty_list_comment");
}

static void testAsyncAwaitYieldAndReturn() {
	LiteralFoldEngine eng({ 0x0f, 4, 1, 0x0f });
	eng.OnCall("pickImage", "[package:image_picker/image_picker.dart] ImagePicker::pickImage");
	auto aw1 = eng.OnCall("Await", "AwaitStub", 0x8e7b70);
	expectEq(aw1, "await#1(pickImage())  ; resume@0x8e7b70", true, "await1_resume");

	// Downstream ReturnAsyncNotFuture picks up await#1 result
	auto ret1 = eng.OnCall("ReturnAsyncNotFuture", "ReturnAsyncNotFutureStub", 0x8e7b98);
	expectEq(ret1, "return async await#1(pickImage())", true, "return_async_propagated");

	// AwaitWithTypeCheck includes <Type> from r1
	eng.OnCall("analyzeImage", "[package:app/scan.dart] Scanner::analyzeImage");
	eng.OnLoadValue(1, "<String?>", false);
	auto aw2 = eng.OnCall("AwaitWithTypeCheck", "AwaitWithTypeCheckStub", 0x8e7bc8);
	expectEq(aw2, "await#2<String?>(analyzeImage())  ; resume@0x8e7bc8", true, "await2_typecheck");

	// YieldAsyncStar and ReturnAsyncStar
	eng.OnLoadValue(0, "\"chunk\"", true, "chunk");
	auto y1 = eng.OnCall("YieldAsyncStar", "YieldAsyncStarStub", 0x900104);
	expectEq(y1, "yield#1(\"chunk\")  ; resume@0x900104", true, "yield1_resume");
	auto retStar = eng.OnCall("ReturnAsyncStar", "ReturnAsyncStarStub", 0x900120);
	expectEq(retStar, "return async*", true, "return_async_star");
}

int main() {
	testMapCompressedWithBoxAndBarrier();
	testMapUncompressedOffsets();
	testMapWithSpillAndClosures();
	testStringInterpolateAndNestedMap();
	testInterpolateSingleInMap();
	testCallArgsDescWithMapAndNamedArgs();
	testClosureContextCaptureAndAccess();
	testDoubleBoxPropagation();
	testInvalidationOnBranchAndIncomplete();
	testInterpolateAcrossBranchAndMissingSlot();
	testGenericCallArgsDesc();
	testRewriteClosureCtxExpr();
	testClosure314ContextCaptureAndBody();
	testGrowableListFoldAndMapPropagation();
	testAsyncAwaitYieldAndReturn();
	return 0;
}
