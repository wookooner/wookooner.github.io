---
title: "IoIsFileOpenedExclusively"
ko: "배타적 열기 확인(내부용)"
kind: function
summary: "Microsoft는 IoIsFileOpenedExclusively 매크로를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioisfileopenedexclusively"
---

## 공식 설명

> Microsoft reserves the IoIsFileOpenedExclusively macro for internal use only. Don't use this macro in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` |  |  |  |

## 출처

- Microsoft Learn: [IoIsFileOpenedExclusively](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioisfileopenedexclusively)
