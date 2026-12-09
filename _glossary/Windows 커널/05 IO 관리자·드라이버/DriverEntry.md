---
title: "DriverEntry"
ko: "드라이버 진입점"
kind: function
aliases: ["GsDriverEntry"]
summary: "드라이버가 로드될 때 처음 불리는 함수. 장치 생성, 디스패치 루틴 등록 등 초기화를 한다."
defined_in: "각 드라이버가 구현 (이름은 관례)"
related: ["[[DRIVER_OBJECT]]", "[[IoCreateDevice]]", "[[MajorFunction]]", "[[DriverUnload]]"]
status: draft
---

## 어떻게 쓰이나

- `NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath);`
- 전형적인 순서: [[IoCreateDevice]] → [[IoCreateSymbolicLink]] → `DriverObject->MajorFunction[...]` 채우기 → `DriverObject->DriverUnload` 설정.
- [[System process|System 프로세스]] 문맥, `PASSIVE_LEVEL`에서 불린다.

## 헷갈리는 점

- 실패를 돌려주면 드라이버가 바로 내려가므로, 이미 만든 장치·링크를 정리하고 반환해야 한다.
- 리버싱 시 실제 시작점은 컴파일러가 넣은 `GsDriverEntry`이고, 그 안에서 진짜 `DriverEntry`를 부른다.
