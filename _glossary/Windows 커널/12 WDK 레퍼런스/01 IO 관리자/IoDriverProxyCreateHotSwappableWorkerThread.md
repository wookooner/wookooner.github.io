---
title: "IoDriverProxyCreateHotSwappableWorkerThread"
ko: "핫스왑 작업자 스레드 생성"
kind: function
summary: "장시간 실행되는 드라이버 작업을 처리할 수 있는 핫스왑 가능한 작업자 스레드를 만든다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE_START_CONTEXT]]", "[[DRIVER_PROXY_HOTSWAP_WORKER_ROUTINE]]", "[[IoRegisterDriverProxyEndpoints]]", "[[PsCreateSystemThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodriverproxycreatehotswappableworkerthread"
---

## 공식 설명

> Creates a hot-swappable worker thread that can handle long-running driver operations.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverProxyExtension` | in |  |  |
| `ThreadHandle` | out |  |  |
| `DesiredAccess` | in |  |  |
| `ObjectAttributes` | in, optional |  |  |
| `ProcessHandle` | in, optional |  |  |
| `ClientId` | out, optional |  |  |
| `WorkerStartContext` | in |  |  |

## 반환값

IoDriverProxyCreateHotSwappableWorkerThread returns one of the following NTSTATUS values: | Return code | Description | |-------------|-------------| | STATUS_SUCCESS | The hot-swappable worker thread was successfully created. | | STATUS_NOT_SUPPORTED | DriverProxy functionality is not available…

## 출처

- Microsoft Learn: [IoDriverProxyCreateHotSwappableWorkerThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodriverproxycreatehotswappableworkerthread)
