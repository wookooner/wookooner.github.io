---
title: "IoGetNextIrpStackLocation"
ko: "다음 I/O 스택 위치 조회"
kind: "function"
aliases: ["IoGetNextIrpStackLocation"]
summary: "아래 드라이버에게 넘길 '다음' I/O 스택 위치 포인터를 얻는다. 포워딩 전에 요청 종류·인자·완료 루틴을 여기에 채운다."
defined_in: "WDM I/O 관리자"
related: ["[[IO_STACK_LOCATION]]", "[[IoCallDriver]]", "[[IoSetCompletionRoutine]]", "[[IoCopyCurrentIrpStackLocationToNext]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

- `PIO_STACK_LOCATION next = IoGetNextIrpStackLocation(Irp);`
- 내가 IRP를 아래 장치로 보낼 때, 그 드라이버가 볼 칸을 미리 채운다: `next->MajorFunction`, `next->Parameters`, `next->DeviceObject` 등.
- `IoCallDriver(target, Irp)`는 `CurrentLocation`을 하나 내려 이 "다음 칸"을 받는 드라이버의 "현재 칸"으로 만든다.

## 헷갈리는 점

- [[IoGetCurrentIrpStackLocation]](내 칸)과 다르다. 현재 칸을 고쳐도 아래 드라이버에는 전달되지 않는다.
- 직접 채우는 대신 보통 [[IoCopyCurrentIrpStackLocationToNext]](완료 루틴 걸 때) 또는 [[IoSkipCurrentIrpStackLocation]](그냥 통과)을 쓴다.

## 확인 방법

- [IoGetNextIrpStackLocation (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetnextirpstacklocation)

## 공식 레퍼런스 (Microsoft Learn)

> The IoGetNextIrpStackLocation routine gives a higher level driver access to the next-lower driver's I/O stack location in an IRP so the caller can set it up for the lower driver.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | A pointer to the IRP. |  |

### 반환값

IoGetNextIrpStackLocation returns a pointer to the next-lower-level driver's I/O stack location in the given IRP.

### 출처

- Microsoft Learn: [IoGetNextIrpStackLocation](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetnextirpstacklocation)
