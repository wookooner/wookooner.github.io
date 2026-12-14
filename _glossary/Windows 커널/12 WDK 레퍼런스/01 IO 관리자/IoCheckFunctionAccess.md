---
title: "IoCheckFunctionAccess"
ko: "함수 액세스 검사(내부용)"
kind: function
summary: "Microsoft는 IoCheckFunctionAccess 함수를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoCheckDesiredAccess]]", "[[SeAccessCheck]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckfunctionaccess"
---

## 공식 설명

> Microsoft reserves the IoCheckFunctionAccess function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `GrantedAccess` |  |  |  |
| `MajorFunction` |  |  |  |
| `MinorFunction` |  |  |  |
| `IoControlCode` |  |  |  |
| `Arg1` |  |  |  |
| `Arg2` |  |  |  |

## 반환값

IoCheckFunctionAccess returns STATUS_SUCCESS if the caller has access to the file; otherwise, it returns STATUS_ACCESS_DENIED.

## 출처

- Microsoft Learn: [IoCheckFunctionAccess](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckfunctionaccess)
