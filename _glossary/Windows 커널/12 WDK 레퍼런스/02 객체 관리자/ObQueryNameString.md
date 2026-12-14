---
title: "ObQueryNameString"
ko: "객체 이름 문자열 조회"
kind: function
summary: "ObQueryNameString 루틴은 호출자가 포인터를 가진 객체에 이름이 있으면 그 이름을 제공한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obquerynamestring"
---

## 공식 설명

> The ObQueryNameString routine supplies the name, if there is one, of a given object to which the caller has a pointer.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in | A pointer to the object for which the name is requested. |  |
| `ObjectNameInfo` | out, optional | A pointer to a caller-allocated buffer, of the following type, that receives the object name information: typedef struct _OBJECT_NAME_INFORMATION { UNICODE_STRING Name; } OBJECT_NAME_INFORMATION,… |  |
| `Length` | in | The size, in bytes, of the buffer that is pointed to by ObjectNameInfo. |  |
| `ReturnLength` | out | A pointer to a caller-allocated variable that receives the size, in bytes, of the returned object name information. |  |

## 반환값

ObQueryNameString returns STATUS_SUCCESS or an NTSTATUS value such as the following: Return code Description STATUS_INFO_LENGTH_MISMATCH The buffer that is pointed to by ObjectNameInfo is too small to hold the requested object name information.

## 출처

- Microsoft Learn: [ObQueryNameString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obquerynamestring)
