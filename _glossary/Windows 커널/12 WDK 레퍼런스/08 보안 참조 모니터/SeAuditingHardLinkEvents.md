---
title: "SeAuditingHardLinkEvents"
ko: "하드 링크 이벤트 감사(내부용)"
kind: function
summary: "Microsoft는 SeAuditingHardLinkEvents 함수를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seauditinghardlinkevents"
---

## 공식 설명

> Microsoft reserves the SeAuditingHardLinkEvents function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AccessGranted` |  |  |  |
| `SecurityDescriptor` |  |  |  |

## 반환값

Reserved.

## 출처

- Microsoft Learn: [SeAuditingHardLinkEvents](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seauditinghardlinkevents)
