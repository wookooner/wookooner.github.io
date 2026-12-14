---
title: "ZwQueryFullAttributesFile"
ko: "파일 전체 특성 조회"
kind: function
summary: "ZwQueryFullAttributesFile 루틴은 지정한 파일의 네트워크 열기 정보를 제공한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryfullattributesfile"
---

## 공식 설명

> The ZwQueryFullAttributesFile routine supplies network open information for the specified file.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ObjectAttributes` | in | A pointer to an OBJECT_ATTRIBUTES structure that supplies the attributes to be used for the file object. |  |
| `FileInformation` | out | A pointer to a FILE_NETWORK_OPEN_INFORMATION structure that receives the returned file attributes information. |  |

## 반환값

ZwQueryFullAttributesFile returns STATUS_SUCCESS on success, or the appropriate error status.

## 출처

- Microsoft Learn: [ZwQueryFullAttributesFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryfullattributesfile)
