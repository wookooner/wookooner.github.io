---
title: "IOMMU"
ko: "입출력 메모리 관리 장치"
kind: "concept"
aliases: ["Input-output memory management unit"]
summary: "장치가 DMA로 접근하는 주소를 변환하고 접근 가능한 메모리 범위를 제한하는 하드웨어다."
defined_in: "Windows 가상화·부팅 보안"
related: ["[[VBS]]"]
status: "draft"
---

## 어떻게 쓰이나

장치가 DMA로 접근하는 주소를 변환하고 접근 가능한 메모리 범위를 제한하는 하드웨어다.

## 헷갈리는 점

CPU 명령 실행에 쓰이는 일반 주소 변환과 대상이 다르다.

## 확인 방법

[WDDM Overview - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/windows-vista-display-driver-model-design-guide)에서 `IOMMU` 표기를 확인한다.
