---
title: "SE_SID"
ko: "최대 크기 SID 공용체"
kind: struct
summary: "SE_SID 공용체는 유효한 최대 크기의 보안 식별자(SID)를 담는다. 이 구조체는 68바이트를 차지하며 스택 할당에 적합하다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_se_sid"
---

## 공식 설명

> The SE_SID union holds the maximum-sized valid Security Identifier (SID). The structure occupies 68-bytes and is suitable for stack allocation.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[SE_SID.Sid|Sid]] — SID 구조체
- [[SE_SID.Buffer|Buffer]] — SID 버퍼

## 출처

- Microsoft Learn: [SE_SID](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_se_sid)
