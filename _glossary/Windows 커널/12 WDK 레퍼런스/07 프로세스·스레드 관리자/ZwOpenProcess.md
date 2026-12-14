---
title: "ZwOpenProcess"
ko: "프로세스 객체 핸들 열기"
kind: function
summary: "ZwOpenProcess 루틴은 프로세스 객체에 대한 핸들을 열고 이 객체에 대한 액세스 권한을 설정한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwopenprocess"
---

## 공식 설명

> Learn how the ZwOpenProcess routine opens a handle to a process object and sets the access rights to this object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | out | A pointer to a variable of type HANDLE. |  |
| `DesiredAccess` | in | An ACCESS_MASK value that contains the access rights that the caller has requested to the process object. |  |
| `ObjectAttributes` | in | A pointer to an OBJECT_ATTRIBUTES structure that specifies the attributes to apply to the process object handle. | [[OBJECT_ATTRIBUTES]] |
| `ClientId` | in, optional | A pointer to a client ID that identifies the thread whose process is to be opened. |  |

## 반환값

ZwOpenProcess returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [ZwOpenProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwopenprocess)
