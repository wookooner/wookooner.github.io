---
title: "MmIsDriverVerifyingByAddress"
ko: "주소로 드라이버 검증 여부 확인"
kind: function
summary: "MmIsDriverVerifyingByAddress 루틴은 지정한 이미지 주소로 식별되는 커널 모드 드라이버가 Driver Verifier로 검증 중이거나 검증 중인 드라이버를 호출하는지 확인한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisdriververifyingbyaddress"
---

## 공식 설명

> The MmIsDriverVerifyingByAddress routine checks whether the kernel-mode driver that is identified by the specified image address is being verified or calls a driver that is being verified by Driver Verifier.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AddressWithinSection` | in | A pointer to the virtual address within the driver image. |  |

## 반환값

MmIsDriverVerifyingByAddress returns TRUE if the specified driver either is in the driver verification list or imports calls to entry points in a driver that is in the driver verification list.

## 출처

- Microsoft Learn: [MmIsDriverVerifyingByAddress](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisdriververifyingbyaddress)
