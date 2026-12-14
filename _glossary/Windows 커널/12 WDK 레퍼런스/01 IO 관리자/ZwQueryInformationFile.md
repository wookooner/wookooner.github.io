---
title: "ZwQueryInformationFile"
ko: "파일 정보 조회"
kind: function
summary: "ZwQueryInformationFile 루틴은 파일 객체에 대한 여러 종류의 정보를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[NtCreateFile]]", "[[NtSetInformationFile]]", "[[NtOpenFile]]", "[[ZwCreateFile]]", "[[IO_STATUS_BLOCK]]", "[[IoCreateFile]]", "[[ACCESS_MASK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryinformationfile"
---

## 공식 설명

> The ZwQueryInformationFile routine returns various kinds of information about a file object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle to a file object. | [[NtCreateFile]], [[NtOpenFile]], [[ZwCreateFile]], [[NtOpenFile]] |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the operation. | [[IO_STATUS_BLOCK]] |
| `FileInformation` | out | Pointer to a caller-allocated buffer into which the routine writes the requested information about the file object. |  |
| `Length` | in | The size, in bytes, of the buffer pointed to by FileInformation. |  |
| `FileInformationClass` | in | Specifies the type of information to be returned about the file, in the buffer that FileInformation points to. | [[IoCreateFile]], [[ACCESS_MASK]], [[ACCESS_MASK]] |

## 반환값

ZwQueryInformationFile returns STATUS_SUCCESS or an appropriate NTSTATUS error code.

## 출처

- Microsoft Learn: [ZwQueryInformationFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryinformationfile)
