---
title: "pci.sys"
ko: "PCI 버스 드라이버"
kind: "file"
aliases: []
summary: "Windows가 PCI 버스의 장치를 열거하고 관리하는 데 쓰는 시스템 드라이버다."
defined_in: "Windows 장치 스택"
related: ["[[Device stack]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows가 PCI 버스의 장치를 열거하고 관리하는 데 쓰는 시스템 드라이버다.

## 헷갈리는 점

해당 버스 위에 연결된 개별 장치의 기능 드라이버가 아니다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `pci.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/introduction-to-device-objects).
