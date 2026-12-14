---
title: "OBJECT_INFORMATION_CLASS"
ko: "객체 정보 클래스"
kind: type
summary: "OBJECT_INFORMATION_CLASS 열거형은 객체에 대해 제공할 정보의 유형을 나타낸다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Object Manager]]"
related: ["[[ZwQueryObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_object_information_class"
---

## 공식 설명

> The OBJECT_INFORMATION_CLASS enumeration type represents the type of information to supply about an object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 2000 |

## 값

- [[OBJECT_INFORMATION_CLASS.ObjectBasicInformation|ObjectBasicInformation]] — 객체 기본 정보
- [[OBJECT_INFORMATION_CLASS.ObjectTypeInformation|ObjectTypeInformation]] — 객체 형식 정보

## 출처

- Microsoft Learn: [OBJECT_INFORMATION_CLASS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_object_information_class)
