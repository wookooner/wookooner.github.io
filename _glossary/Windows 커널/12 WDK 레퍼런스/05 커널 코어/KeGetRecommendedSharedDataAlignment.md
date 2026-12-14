---
title: "KeGetRecommendedSharedDataAlignment"
ko: "공유 데이터 권장 정렬 반환"
kind: function
summary: "KeGetRecommendedSharedDataAlignment 루틴은 둘 이상의 프로세서가 접근할 수 있는 메모리 구조체의 선호 정렬을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetrecommendedshareddataalignment"
---

## 공식 설명

> The KeGetRecommendedSharedDataAlignment routine returns the preferred alignment for memory structures that can be accessed by more than one processor.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 반환값

KeGetRecommendedSharedDataAlignment returns the preferred alignment, in bytes, for memory structures that can be shared by more than one processor.

## 출처

- Microsoft Learn: [KeGetRecommendedSharedDataAlignment](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetrecommendedshareddataalignment)
