---
title: "PsRemoveLoadImageNotifyRoutine"
ko: "이미지 로드 알림 루틴 제거"
kind: function
summary: "PsRemoveLoadImageNotifyRoutine 루틴은 PsSetLoadImageNotifyRoutine 루틴이 등록한 콜백 루틴을 제거한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psremoveloadimagenotifyroutine"
---

## 공식 설명

> The PsRemoveLoadImageNotifyRoutine routine removes a callback routine that was registered by the PsSetLoadImageNotifyRoutine routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotifyRoutine` | in | Pointer to the callback routine that the driver has previously registered through PsSetLoadImageNotifyRoutine. |  |

## 반환값

PsRemoveLoadImageNotifyRoutine returns STATUS_SUCCESS if it successfully removes the callback routine, or STATUS_PROCEDURE_NOT_FOUND if the value of NotifyRoutine does not match any registered callback routine.

## 출처

- Microsoft Learn: [PsRemoveLoadImageNotifyRoutine](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psremoveloadimagenotifyroutine)
