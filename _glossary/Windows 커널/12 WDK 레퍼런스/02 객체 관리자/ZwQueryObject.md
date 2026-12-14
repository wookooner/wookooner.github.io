---
title: "ZwQueryObject"
ko: "객체 정보 조회"
kind: function
summary: "ZwQueryObject 루틴은 제공된 객체에 대한 정보를 제공한다. NtQueryObject 호출이 사용자 모드에서 이루어지는 경우 NtQueryObject라는 이름을 사용한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryobject"
---

## 공식 설명

> The ZwQueryObject routine provides information about a supplied object. If the call to NtQueryObject is in user mode, use the name NtQueryObject.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in, optional | A handle to the object to obtain information about. |  |
| `ObjectInformationClass` | in | Specifies an OBJECT_INFORMATION_CLASS value that determines the type of information returned in the ObjectInformation buffer. |  |
| `ObjectInformation` | out, optional | A pointer to a caller-allocated buffer that receives the requested information. |  |
| `ObjectInformationLength` | in | Specifies the size, in bytes, of the ObjectInformation buffer. |  |
| `ReturnLength` | out, optional | A pointer to a variable that receives the size, in bytes, of the requested key information. |  |

## 반환값

ZwQueryObject returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwQueryObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryobject)
