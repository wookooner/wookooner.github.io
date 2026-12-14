---
title: "ZwQueryInformationByName"
ko: "파일 이름으로 정보 조회"
kind: function
summary: "ZwQueryInformationByName은 파일 이름으로 지정한 파일에 대해 요청한 정보를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[IO_STATUS_BLOCK]]", "[[ZwQueryInformationFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryinformationbyname"
---

## 공식 설명

> ZwQueryInformationByName returns the requested information about a file specified by file name.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ObjectAttributes` | in | Pointer to an OBJECT_ATTRIBUTES structure that contains the file's attributes, including file name. |  |
| `IoStatusBlock` | out | Pointer an IO_STATUS_BLOCK structure containing the caller's I/O status. | [[IO_STATUS_BLOCK]] |
| `FileInformation` | out | Pointer to the caller-supplied buffer in which to return the requested information about the file. |  |
| `Length` | in | Length, in bytes, of the buffer that *FileInformation* points to. |  |
| `FileInformationClass` | in | A FILE_INFORMATION_CLASS value that identifies the type of file information to return in the buffer that *FileInformation* points to. *FileInformationClass* can be one of the following values. \| FILE_INFORMATION_CLASS… |  |

## 반환값

ZwQueryInformationByName returns STATUS_SUCCESS upon successful completion; otherwise it returns an error code, such as one of the following. | Error Code | Meaning | | ---------- | ------- | | STATUS_INVALID_PARAMETER | The *FileInformationClass* parameter contains an invalid value. | |…

## 출처

- Microsoft Learn: [ZwQueryInformationByName](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryinformationbyname)
