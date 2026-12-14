---
title: "ZwMakeTemporaryObject"
ko: "객체를 임시로 변경"
kind: function
summary: "ZwMakeTemporaryObject 루틴은 객체의 특성을 변경하여 임시 객체로 만든다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ZwClose]]", "[[ZwCreateDirectoryObject]]", "[[NtCreateFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmaketemporaryobject"
---

## 공식 설명

> The ZwMakeTemporaryObject routine changes the attributes of an object to make it temporary.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | Handle to an object of any type. |  |

## 반환값

ZwMakeTemporaryObject returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [ZwMakeTemporaryObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmaketemporaryobject)
