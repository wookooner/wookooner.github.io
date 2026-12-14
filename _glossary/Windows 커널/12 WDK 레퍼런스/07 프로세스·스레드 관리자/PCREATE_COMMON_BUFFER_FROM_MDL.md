---
title: "PCREATE_COMMON_BUFFER_FROM_MDL"
ko: "MDL로 공용 버퍼 생성"
kind: function
summary: "CreateCommonBufferFromMdl 루틴은 장치 액세스 호환성을 확인하고 변환 유형에 따라 메모리를 연속된 논리 범위에 매핑하여 MDL로부터 공용 버퍼를 생성하려 시도한다. 다른 공용 버퍼 할당 함수와 마찬가지로 이 함수는 forward progress 보장을 제공하지 않는다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[Process Manager]]"
related: ["[[IoGetDmaAdapter]]", "[[MmBuildMdlForNonPagedPool]]", "[[MmProbeAndLockSelectedPages]]", "[[MmAllocatePagesForMdl]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-pcreate-common-buffer-from-mdl"
---

## 공식 설명

> The CreateCommonBufferFromMdl routine will attempt to create a common buffer from an MDL by testing for device access compatibility and potentially mapping the memory to a contiguous logical range depending on the translation type. Like all other common buffer allocation functions, this function does not provide a forward progress guarantee.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DmaAdapter` | in | Provides a pointer to the DMA Adapter that is performing the operation. |  |
| `Mdl` | in | Provides the MDL that will be mapped to a common buffer. | [[MmBuildMdlForNonPagedPool]], [[MmProbeAndLockSelectedPages]], [[MmAllocatePagesForMdl]] |
| `ExtendedConfigs` | in | Provides an optional array of DMA_COMMON_BUFFER_EXTENDED_CONFIGURATION structures to further configure the creation of the MDL backed common buffer. |  |
| `ExtendedConfigsCount` | in | Provides the number of extended configurations in the *ExtendedConfigs* array. |  |
| `LogicalAddress` | out | On success provides the logical address of the resulting common buffer. |  |

## 반환값

CreateCommonBufferFromMdl return STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [PCREATE_COMMON_BUFFER_FROM_MDL](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-pcreate-common-buffer-from-mdl)
