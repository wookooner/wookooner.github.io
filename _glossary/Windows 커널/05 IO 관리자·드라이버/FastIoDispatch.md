---
title: "FastIoDispatch"
ko: "빠른 I/O 디스패치 테이블"
kind: field
aliases: ["Fast I/O", "FAST_IO_DISPATCH"]
summary: "DRIVER_OBJECT가 가리키는 FAST_IO_DISPATCH 테이블. IRP를 만들지 않고 처리할 수 있는 빠른 경로의 콜백 모음."
defined_in: "WDK 헤더 (wdm.h) · DRIVER_OBJECT 멤버"
related: ["[[DRIVER_OBJECT]]", "[[IRP]]", "[[MajorFunction]]"]
status: draft
---

## 어떻게 쓰이나

- `DriverEntry`에서 `DriverObject->FastIoDispatch`에 자신의 `FAST_IO_DISPATCH` 테이블 주소를 넣는다.
- I/O Manager는 읽기/쓰기 같은 일부 연산을 IRP를 할당하지 않고 이 콜백으로 바로 시도한다. 콜백이 처리를 거절하면 평소대로 IRP 경로로 넘어간다.
- 캐시된 데이터의 빠른 읽기·쓰기 등 자주 쓰는 경로의 비용을 줄이는 최적화다.

## 헷갈리는 점

- [[MajorFunction]] 배열과 다른 테이블이다. MajorFunction은 IRP 경로의 분배표, FastIoDispatch는 IRP를 건너뛰는 경로의 콜백표다.
- Fast I/O 경로에는 IRP가 없으므로 그 경로의 버퍼·완료 처리는 IRP 모델과 다르게 봐야 한다.

## 확인 방법

- `dt nt!_DRIVER_OBJECT <주소> FastIoDispatch`로 테이블 포인터를 확인한다.
