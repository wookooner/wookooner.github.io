---
title: "DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT"
ko: "핫스왑 작업자 시작 컨텍스트"
kind: struct
summary: "핫스왑 가능한 작업자 스레드를 시작하기 위한 매개변수를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoDriverProxyCreateHotSwappableWorkerThread]]", "[[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_hotswap_worker_routine_start_context"
---

## 공식 설명

> Contains parameters for starting a hot-swappable worker thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.WorkerRoutine|WorkerRoutine]] — 작업자 콜백 루틴
- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.Context|Context]] — 드라이버 정의 컨텍스트
- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.WaitType|WaitType]] — 대기 유형
- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.WaitReason|WaitReason]] — 대기 이유
- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.WaitMode|WaitMode]] — 대기 모드
- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.Altertable|Altertable]] — 경고 가능 여부
- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.HasTimeout|HasTimeout]] — 타임아웃 지정 여부
- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.Timeout|Timeout]] — 타임아웃 값
- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.EventCount|EventCount]] — 이벤트 수
- [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.Events[ANYSIZE_ARRAY]|Events[ANYSIZE_ARRAY]]] — 대기 이벤트 배열

## 출처

- Microsoft Learn: [DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_hotswap_worker_routine_start_context)
