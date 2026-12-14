---
title: "ZwOpenSection"
ko: "섹션 객체 핸들 열기"
kind: function
summary: "ZwOpenSection 루틴은 기존 섹션 객체에 대한 핸들을 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ZwCreateSection]]", "[[ZwMapViewOfSection]]", "[[ZwUnmapViewOfSection]]", "[[ZwClose]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopensection"
---

## 공식 설명

> The ZwOpenSection routine opens a handle for an existing section object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionHandle` | out | Pointer to a HANDLE variable that receives a handle to the section object. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. | [[ZwCreateSection]] |
| `ObjectAttributes` | in | Pointer to an OBJECT_ATTRIBUTES structure that specifies the object name and other attributes. | [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]] |

## 반환값

ZwOpenSection returns STATUS_SUCCESS on success, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [ZwOpenSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopensection)
