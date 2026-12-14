---
title: "NtManagePartition"
ko: "파티션 정보 조회/설정"
kind: function
summary: "NtManagePartition 함수는 파티션에 대한 정보를 가져오고 설정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ntmanagepartition"
---

## 공식 설명

> The NtManagePartition function gets and sets information for a partition.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `TargetHandle` | in | Supplies a handle to a partition. |  |
| `SourceHandle` | in, optional | Optionally supplies a handle to a source partition. |  |
| `PartitionInformationClass` | in | Supplies the partition object information class which is to be managed. |  |
| `PartitionInformation` | in, out | Supplies a pointer to a buffer which contains the specified information. |  |
| `PartitionInformationLength` | in | Supplies the length, in bytes, of the partition information buffer. |  |

## 반환값

Returns an appropriate NTSTATUS value.

## 출처

- Microsoft Learn: [NtManagePartition](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ntmanagepartition)
