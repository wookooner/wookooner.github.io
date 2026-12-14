---
title: "ZwDuplicateObject"
ko: "객체 핸들 복제"
kind: function
summary: "ZwDuplicateObject 루틴은 지정한 원본 핸들의 복제본인 핸들을 만든다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwduplicateobject"
---

## 공식 설명

> The ZwDuplicateObject routine creates a handle that is a duplicate of the specified source handle.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SourceProcessHandle` | in | A handle to the source process for the handle being duplicated. |  |
| `SourceHandle` | in | The handle to duplicate. |  |
| `TargetProcessHandle` | in, optional | A handle to the target process that is to receive the new handle. |  |
| `TargetHandle` | out, optional | A pointer to a HANDLE variable into which the routine writes the new duplicated handle. |  |
| `DesiredAccess` | in | An ACCESS_MASK value that specifies the desired access for the new handle. |  |
| `HandleAttributes` | in | A ULONG that specifies the desired attributes for the new handle. |  |
| `Options` | in | A set of flags to control the behavior of the duplication operation. |  |

## 반환값

ZwDuplicateObject returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [ZwDuplicateObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwduplicateobject)
