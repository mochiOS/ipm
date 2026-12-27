/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_QUERY_H
#define IPM_QUERY_H

#include "ea01_dispatch.h"

enum { IpmQueryMaxBytes = 64 };

typedef struct ipm_query_budget {
	uint64_t deliveries;
	uint64_t bytes;
} ipm_query_budget_t;

typedef struct ipm_query_value {
	ipm_ea01_ref_t target;
	uint64_t version;
	/* 同じ版の応答を送出順に並べる。各単位は独立した正準 CBOR 値。 */
	size_t size;
	uint8_t bytes[IpmQueryMaxBytes];
	/* 全てゼロなら各単位を順に一度だけ送る。再送契約は単一の値に限る。 */
	ipm_query_budget_t budget;
} ipm_query_value_t;

typedef enum ipm_query_boundary {
	IpmQueryAccept,
	IpmQueryObserve,
	IpmQueryDisclose,
	IpmQueryMaterialize,
	/* 転送中の一単位を維持できるかを確認する。追加の送出枠は使わない。 */
	IpmQueryPending,
} ipm_query_boundary_t;

typedef enum ipm_query_resolution {
	IpmQueryWaiting,
	IpmQueryReady,
	IpmQueryFailed,
} ipm_query_resolution_t;

typedef enum ipm_query_delivery {
	IpmQueryDelivered,
	IpmQueryUncertain,
	/* 端点に一切渡らなかったと確認できる場合だけ使う。 */
	IpmQueryNotDelivered,
} ipm_query_delivery_t;

/* 一つの保護記録と同じ寿命を持つ。要求の参照先は保存済みの正準包絡。 */
typedef struct ipm_query_grant {
	ipm_ea01_ref_t scope;
	ipm_ea01_source_t source;
	ipm_ea01_submit_t request;
	ipm_query_value_t value;
	/* 追加開示だけが同じスコープ内の元の通番を持つ。 */
	uint64_t origin;
	/* 送出回数と総量には確認を失った分も含める。再送でも確認済み位置は戻さない。 */
	ipm_query_budget_t issued;
	size_t confirmed;
	size_t end;
	bool cancelled;
	bool spent;
	bool uncertain;
} ipm_query_grant_t;

/* 同じ宛先への追加開示を一件だけ登録する。ACK 後も消費済みの枠は戻さない。
 * 登録元は元の要求番号・対象・版・新しい権限を固定し、各境界で再検査する。 */
typedef struct ipm_query_disclosure {
	uint64_t origin;
	ipm_ea01_ref_t target;
	uint64_t version;
	ipm_ea01_ref_t authority;
	/* 両方ゼロなら従来の単一値。範囲は先頭を 0 とする送出単位で固定する。 */
	size_t first;
	size_t units;
	ipm_query_budget_t budget;
	bool (*authorize)(void *, const ipm_query_grant_t *, ipm_query_boundary_t);
	bool consumed;
} ipm_query_disclosure_t;

/* 起動・宛先・版と送出済みの一単位を固定する。再送では同じ範囲でも回数が異なる。 */
typedef struct ipm_query_transfer {
	uint64_t epoch;
	ipm_ea01_ref_t scope;
	ipm_ea01_source_t source;
	uint64_t serial;
	ipm_ea01_ref_t target;
	uint64_t version;
	uint64_t ordinal;
	size_t first;
	size_t end;
} ipm_query_transfer_t;

/* IPM 内の転送担当だけが登録する。epoch と登録内容はスコープの寿命中固定する。
 * handoff は戻る前に識別情報と本文を複製する。未確定なら IpmQueryUncertain を返す。
 * 委任付き照会では handoff を NULL とし、本文は deliver で同期送出する。
 * この場合は起動世代に固定した poll だけが、送出済みの一単位の結果を回収できる。
 * poll は待機せず、転送担当が記録した識別情報と結果を返す。受信者の ACK は使わない。
 * grant が取消済みなら未受信分の撤回を試み、結果を確認できるまで IpmQueryUncertain を返す。 */
typedef struct ipm_query_transport {
	uint64_t epoch;
	ipm_query_delivery_t (*handoff)(void *, const ipm_query_transfer_t *, ipm_cbor_span_t);
	ipm_query_delivery_t (*poll)(void *, uint64_t serial, ipm_query_transfer_t *);
} ipm_query_transport_t;

/* 単一の受信処理が更新・失効・送出を直列化する。各関数から再入しない。
 * snapshot は型と引数を検査し、保護された同一版から応答を構築する。
 * authorize は各境界で現在の権限・制約・期限を確認する。
 * deliver は指定端点へ同期的に引き渡す。送出後の確認喪失では枠を戻さない。 */
typedef struct ipm_query {
	ipm_query_grant_t *grants;
	size_t count;
	size_t byte_limit;
	size_t chunk_limit;
	ipm_ea01_reason_t (*snapshot)(void *, const ipm_ea01_submit_t *, ipm_query_value_t *);
	bool (*authorize)(void *, const ipm_query_grant_t *, ipm_query_boundary_t);
	ipm_query_delivery_t (*deliver)(void *, ipm_ea01_source_t, ipm_cbor_span_t);
	/* 登録元がスコープの寿命中固定する。無期限の場合だけ NULL。 */
	struct ipm_time_limit *limit;
	/* 遅延結果だけに設定する。snapshot は対象・版・予算を予約し、本文を返さない。
	 * resolve は同じ受付記録の結果だけを参照し、元の操作を発行しない。 */
	ipm_query_resolution_t (*resolve)(void *, const ipm_query_grant_t *, ipm_query_value_t *);
} ipm_query_t;

/* 未確定の一単位だけを照合する。処理中・未到着・不一致なら記録を保持する。 */
bool ipm_query_poll(ipm_ea01_scope_t *scope, size_t index);
void ipm_query_cancel(ipm_query_grant_t *grant);

#endif
