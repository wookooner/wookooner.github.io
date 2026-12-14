---
title: "DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE"
ko: "핫스왑 작업자 루틴"
kind: function
summary: "핫스왑 가능한 작업자 스레드에서 실행되는 콜백 루틴을 정의한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoDriverProxyCreateHotSwappableWorkerThread]]", "[[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_proxy_hotswap_worker_routine"
---

## 공식 설명

> Defines a callback routine that runs in a hot-swappable worker thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `WorkerContext` | in |  |  |
| `WaitStatus` | in |  |  |

## 반환값

DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE returns one of the following values: | Return value | Description | |--------------|-------------| | TRUE | The worker thread should continue running and wait again on the specified objects. | | FALSE | The worker thread should terminate. |

## 출처

- Microsoft Learn: [DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_proxy_hotswap_worker_routine)
