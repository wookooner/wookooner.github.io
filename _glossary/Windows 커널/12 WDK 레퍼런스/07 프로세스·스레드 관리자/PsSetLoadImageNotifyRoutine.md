---
title: "PsSetLoadImageNotifyRoutine"
ko: "이미지 로드 콜백 등록"
kind: function
summary: "이미지가 로드(메모리에 매핑)될 때마다 알림을 받는 드라이버 제공 콜백을 등록한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutine"
---

## 공식 설명

> The PsSetLoadImageNotifyRoutine routine registers a driver-supplied callback that is subsequently notified whenever an image is loaded (or mapped into memory).

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotifyRoutine` | in | A pointer to the caller-implemented PLOAD_IMAGE_NOTIFY_ROUTINE callback routine for load-image notifications. |  |

## 반환값

PsSetLoadImageNotifyRoutine either returns STATUS_SUCCESS or it returns STATUS_INSUFFICIENT_RESOURCES if it failed the callback registration.

## 출처

- Microsoft Learn: [PsSetLoadImageNotifyRoutine](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutine)
