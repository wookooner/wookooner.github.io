---
title: "DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT.WorkerRoutine"
ko: "작업자 콜백 루틴"
kind: field
summary: "작업자 스레드가 지정된 이벤트를 기다리다 깨어날 때 호출되는 DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE 콜백 함수에 대한 포인터이다."
defined_in: "DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT의 필드 (wdm.h)"
related: ["[[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT]]", "[[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_hotswap_worker_routine_start_context"
---

## 공식 설명

> A pointer to a DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE callback function that will be called when the worker thread wakes up from waiting on the specified events.

- 소속: [[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT]] (`wdm.h`)

## 출처

- Microsoft Learn: [DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_hotswap_worker_routine_start_context)
