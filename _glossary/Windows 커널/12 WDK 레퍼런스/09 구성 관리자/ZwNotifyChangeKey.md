---
title: "ZwNotifyChangeKey"
ko: "레지스트리 키 변경 통지"
kind: function
summary: "ZwNotifyChangeKey 함수에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Configuration Manager]]"
related: ["[[IO_STATUS_BLOCK]]", "[[WORK_QUEUE_ITEM]]", "[[ZwCreateKey]]", "[[ZwOpenKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwnotifychangekey"
---

## 공식 설명

> Learn more about the ZwNotifyChangeKey function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | in | Handle to the key to register a notification routine for. | [[ZwCreateKey]], [[ZwOpenKey]] |
| `Event` | in, optional | Optional handle to a caller-created event to be set to the Signaled state when the operation completes. |  |
| `ApcRoutine` | in, optional | Pointer to a caller-supplied APC routine to run after the operation completes. | [[WORK_QUEUE_ITEM]] |
| `ApcContext` | in, optional | Pointer to pass as an argument to the APC routine that ApcRoutine points to. |  |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that contains the final status and information about the operation. | [[IO_STATUS_BLOCK]] |
| `CompletionFilter` | in | Bitmask of operations that cause the driver to be notified. |  |
| `WatchTree` | in | If TRUE, the driver is notified about changes to all subkeys of the specified key. |  |
| `Buffer` | out, optional | Reserved. |  |
| `BufferSize` | in | Reserved. |  |
| `Asynchronous` | in | If FALSE, the routine does not return until the specified event occurs. |  |

## 반환값

The ZwNotifyChangeKey routine returns STATUS_SUCCESS on success, or the appropriate NTSTATUS value otherwise.

## 출처

- Microsoft Learn: [ZwNotifyChangeKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwnotifychangekey)
