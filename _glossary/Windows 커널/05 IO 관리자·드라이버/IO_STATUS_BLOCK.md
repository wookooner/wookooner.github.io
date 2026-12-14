---
title: "IO_STATUS_BLOCK"
ko: "I/O 상태 블록"
kind: struct
aliases: ["_IO_STATUS_BLOCK", "IoStatus.Information"]
summary: "I/O 결과를 담는 구조체. Status(NTSTATUS)와 Information(보통 전송 바이트 수) 두 칸."
defined_in: "WDK 헤더 (wdm.h) · 공개 구조체"
related: ["[[IoCompleteRequest]]", "[[NTSTATUS]]", "[[SystemBuffer]]", "[[IRP.IoStatus]]"]
status: draft
---

## 어떻게 쓰이나

- `typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK;`
- IRP 안에 `Irp->IoStatus`로 있고, 사용자 모드 `NtDeviceIoControlFile`도 이 구조체로 결과를 받는다.
- `DeviceIoControl`의 `lpBytesReturned` = `Information`.

## 헷갈리는 점

- METHOD_BUFFERED에서 `Information`이 사용자에게 복사될 바이트 수를 정한다. 크게 잡으면 [[Info leak]].

## 공식 레퍼런스 (Microsoft Learn)

> A driver sets an IRP's I/O status block to indicate the final status of an I/O request, before calling IoCompleteRequest for the IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[IO_STATUS_BLOCK.Status|Status]] — 완료 상태
- [[IO_STATUS_BLOCK.Pointer|Pointer]] — 예약됨
- [[IO_STATUS_BLOCK.Information|Information]] — 정보 값

### 출처

- Microsoft Learn: [IO_STATUS_BLOCK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_status_block)
