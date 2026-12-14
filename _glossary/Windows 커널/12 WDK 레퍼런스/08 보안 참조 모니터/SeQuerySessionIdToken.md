---
title: "SeQuerySessionIdToken"
ko: "세션 ID 토큰 조회(내부용)"
kind: function
summary: "Microsoft는 SeQuerySessionIdToken 함수를 내부용으로만 예약해 두었으며, 코드에서 사용하지 않아야 한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysessionidtoken"
---

## 공식 설명

> Microsoft reserves the SeQuerySessionIdToken function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Token` |  |  |  |
| `SessionId` |  |  |  |

## 반환값

Reserved.

## 출처

- Microsoft Learn: [SeQuerySessionIdToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysessionidtoken)
