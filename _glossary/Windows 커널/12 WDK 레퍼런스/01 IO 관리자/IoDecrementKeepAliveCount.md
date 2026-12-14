---
title: "IoDecrementKeepAliveCount"
ko: "KeepAlive 카운트 감소"
kind: function
summary: "IoDecrementKeepAliveCount 루틴은 특정 장치의 Windows 앱과 연결된 참조 횟수를 감소시킨다."
defined_in: "ntddk.h · Ntoskrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iodecrementkeepalivecount"
---

## 공식 설명

> The IoDecrementKeepAliveCount routine decrements a reference count associated with a Windows app on a specific device.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 라이브러리 | Ntoskrnl.lib · Ntoskrnl.exe |
| 최소 지원 | Available in Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in, out | The file object handle to the device. |  |
| `Process` | in, out | The process associated with the device. |  |

## 반환값

This routine returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [IoDecrementKeepAliveCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iodecrementkeepalivecount)
