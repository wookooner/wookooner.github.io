---
title: "PsSetLoadImageNotifyRoutineEx"
ko: "이미지 로드 알림 루틴 등록(확장)"
kind: function
summary: "PsSetLoadImageNotifyRoutineEx 루틴은 이미지가 로드(또는 메모리에 매핑)될 때마다 알림을 받는 드라이버 제공 콜백을 등록한다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode)"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutineex"
---

## 공식 설명

> The PsSetLoadImageNotifyRoutineEx routine registers a driver-supplied callback that is subsequently notified whenever an image is loaded (or mapped into memory).

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotifyRoutine` | in | A pointer to the caller-implemented PLOAD_IMAGE_NOTIFY_ROUTINE callback routine for load-image notifications. |  |
| `Flags` | in | Supplies a bitmask of flags that control the callback function. |  |

## 반환값

Return code Description STATUS_SUCCESS The callback was successfully registered.

## 출처

- Microsoft Learn: [PsSetLoadImageNotifyRoutineEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutineex)
