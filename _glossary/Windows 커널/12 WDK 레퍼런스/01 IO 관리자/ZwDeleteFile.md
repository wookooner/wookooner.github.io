---
title: "ZwDeleteFile"
ko: "파일 삭제"
kind: function
summary: "ZwDeleteFile 함수에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[보안 설명자]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwdeletefile"
---

## 공식 설명

> Learn more about the ZwDeleteFile function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ObjectAttributes` | in | A pointer to an OBJECT_ATTRIBUTES structure that contains the attributes supplied by the caller to be used for the file object. | [[보안 설명자]], [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]] |

## 반환값

ZwDeleteFile returns STATUS_SUCCESS or an appropriate error status representing the final completion status of the operation.

## 출처

- Microsoft Learn: [ZwDeleteFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwdeletefile)
