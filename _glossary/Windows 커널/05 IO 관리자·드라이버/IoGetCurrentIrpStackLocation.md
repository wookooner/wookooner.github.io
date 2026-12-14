---
title: "IoGetCurrentIrpStackLocation"
ko: "현재 I/O 스택 위치 조회"
kind: "function"
aliases: []
summary: "IRP에서 현재 드라이버가 처리할 I/O 스택 위치를 가리키는 포인터를 얻는다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

IRP에서 현재 드라이버가 처리할 I/O 스택 위치를 가리키는 포인터를 얻는다.

## 헷갈리는 점

CPU의 스레드 호출 스택을 조회하는 함수가 아니다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).

## 공식 레퍼런스 (Microsoft Learn)

> The IoGetCurrentIrpStackLocation routine returns a pointer to the caller's I/O stack location in the specified IRP.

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

IoGetCurrentIrpStackLocation returns a pointer to an IO_STACK_LOCATION structure that contains the I/O stack location for the driver.

### 출처

- Microsoft Learn: [IoGetCurrentIrpStackLocation](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetcurrentirpstacklocation)
