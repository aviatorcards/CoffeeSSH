import CoreGraphics
import SwiftUI

#if os(iOS) || os(visionOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Highlight rectangles and selection handles in the terminal content's coordinate space.
struct TerminalSelectionChrome: Equatable {
    var rects: [CGRect] = []
    var startHandle: CGPoint = .zero
    var endHandle: CGPoint = .zero
    var showsHandles: Bool = false

    private static let handleRadius: CGFloat = 6

    func handleCenter(isStart: Bool) -> CGPoint {
        let point = isStart ? startHandle : endHandle
        let dy = isStart ? -Self.handleRadius : Self.handleRadius
        return CGPoint(x: point.x, y: point.y + dy)
    }

    /// Which handle the touch is on, when it is close enough to grab.
    func handleIsStart(at point: CGPoint, radius: CGFloat = 28) -> Bool? {
        guard showsHandles else { return nil }
        func distance(_ a: CGPoint, _ b: CGPoint) -> CGFloat {
            hypot(a.x - b.x, a.y - b.y)
        }
        let startDistance = min(
            distance(point, handleCenter(isStart: true)),
            distance(point, startHandle)
        )
        let endDistance = min(
            distance(point, handleCenter(isStart: false)),
            distance(point, endHandle)
        )
        guard min(startDistance, endDistance) <= radius else { return nil }
        return startDistance <= endDistance
    }
}

enum TerminalSelectionDrawing {
    static func draw(_ chrome: TerminalSelectionChrome, in context: CGContext) {
        context.saveGState()
        context.setFillColor(CGColor(red: 0.0, green: 0.478, blue: 1.0, alpha: 0.28))
        for rect in chrome.rects where rect.width > 0 && rect.height > 0 {
            let path = CGPath(roundedRect: rect, cornerWidth: 2, cornerHeight: 2, transform: nil)
            context.addPath(path)
            context.fillPath()
        }
        if chrome.showsHandles {
            strokeHandle(at: chrome.handleCenter(isStart: true), caret: chrome.startHandle, in: context)
            strokeHandle(at: chrome.handleCenter(isStart: false), caret: chrome.endHandle, in: context)
        }
        context.restoreGState()
    }

    private static func strokeHandle(at center: CGPoint, caret: CGPoint, in context: CGContext) {
        context.setStrokeColor(CGColor(red: 0.0, green: 0.478, blue: 1.0, alpha: 1))
        context.setFillColor(CGColor(red: 0.0, green: 0.478, blue: 1.0, alpha: 1))
        context.setLineWidth(2)
        context.move(to: caret)
        context.addLine(to: center)
        context.strokePath()

        let radius: CGFloat = 6
        let oval = CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2)
        context.fillEllipse(in: oval)
        context.setStrokeColor(CGColor(gray: 1, alpha: 1))
        context.setLineWidth(1.5)
        context.strokeEllipse(in: oval)
    }
}

#if os(iOS) || os(visionOS)

/// Touch overlay for terminal selection. It does not become first responder, so the
/// hidden key-capture view keeps the keyboard. Scrolling stays on the enclosing scroll
/// view; scrolling is paused only while a selection drag is in progress.
struct TerminalSelectionSurface: UIViewRepresentable {
    var chrome: TerminalSelectionChrome
    var menuToken: Int
    var menuPoint: CGPoint
    var canCopy: Bool
    var canPaste: Bool
    var interactionsEnabled: Bool
    var onTap: (CGPoint) -> Void
    var onWordSelect: (CGPoint) -> Void
    var onDragBegan: (CGPoint) -> Void
    var onExtend: (CGPoint) -> Void
    var onGestureEnded: (_ point: CGPoint, _ dragged: Bool, _ showMenu: Bool) -> Void
    var onHandleDrag: (_ isStart: Bool, _ point: CGPoint, _ phase: Int) -> Void
    var onPinchBegan: () -> Void
    var onPinchChanged: (CGFloat) -> Void
    var onPinchEnded: () -> Void
    var onCopy: () -> Void
    var onPaste: () -> Void

    func makeUIView(context: Context) -> TerminalSelectionUIView {
        let view = TerminalSelectionUIView()
        view.installIfNeeded()
        view.onTap = onTap
        view.onWordSelect = onWordSelect
        view.onDragBegan = onDragBegan
        view.onExtend = onExtend
        view.onGestureEnded = onGestureEnded
        view.onHandleDrag = onHandleDrag
        view.onPinchBegan = onPinchBegan
        view.onPinchChanged = onPinchChanged
        view.onPinchEnded = onPinchEnded
        view.onCopy = onCopy
        view.onPaste = onPaste
        return view
    }

    func updateUIView(_ view: TerminalSelectionUIView, context: Context) {
        view.installIfNeeded()
        view.chrome = chrome
        view.canCopy = canCopy
        view.canPaste = canPaste
        view.isUserInteractionEnabled = interactionsEnabled
        view.onTap = onTap
        view.onWordSelect = onWordSelect
        view.onDragBegan = onDragBegan
        view.onExtend = onExtend
        view.onGestureEnded = onGestureEnded
        view.onHandleDrag = onHandleDrag
        view.onPinchBegan = onPinchBegan
        view.onPinchChanged = onPinchChanged
        view.onPinchEnded = onPinchEnded
        view.onCopy = onCopy
        view.onPaste = onPaste
        if menuToken != view.presentedMenuToken {
            view.presentedMenuToken = menuToken
            if menuToken > 0 {
                view.presentMenu(at: menuPoint)
            }
        }
        view.setNeedsDisplay()
    }
}

final class TerminalSelectionUIView: UIView, UIGestureRecognizerDelegate, UIEditMenuInteractionDelegate {
    var chrome = TerminalSelectionChrome()
    var canCopy = false
    var canPaste = false
    var presentedMenuToken = 0

    var onTap: ((CGPoint) -> Void)?
    var onWordSelect: ((CGPoint) -> Void)?
    var onDragBegan: ((CGPoint) -> Void)?
    var onExtend: ((CGPoint) -> Void)?
    var onGestureEnded: ((CGPoint, Bool, Bool) -> Void)?
    var onHandleDrag: ((Bool, CGPoint, Int) -> Void)?
    var onPinchBegan: (() -> Void)?
    var onPinchChanged: ((CGFloat) -> Void)?
    var onPinchEnded: (() -> Void)?
    var onCopy: (() -> Void)?
    var onPaste: (() -> Void)?

    private let longPress = UILongPressGestureRecognizer()
    private let tap = UITapGestureRecognizer()
    private let handlePan = UIPanGestureRecognizer()
    private let pinch = UIPinchGestureRecognizer()
    private var editMenu: UIEditMenuInteraction?
    private var draggingStartHandle = true
    private var scrollDisabledByUs = false
    private var didInstall = false

    func installIfNeeded() {
        guard !didInstall else { return }
        didInstall = true
        let menu = UIEditMenuInteraction(delegate: self)
        editMenu = menu
        addInteraction(menu)
        backgroundColor = .clear
        isOpaque = false
        isAccessibilityElement = false
        contentMode = .redraw

        longPress.addTarget(self, action: #selector(handleLongPress(_:)))
        longPress.minimumPressDuration = 0.45
        longPress.allowableMovement = 12
        longPress.delegate = self
        longPress.cancelsTouchesInView = true
        addGestureRecognizer(longPress)

        tap.addTarget(self, action: #selector(handleTap(_:)))
        tap.require(toFail: longPress)
        tap.delegate = self
        addGestureRecognizer(tap)

        handlePan.addTarget(self, action: #selector(handleHandlePan(_:)))
        handlePan.maximumNumberOfTouches = 1
        handlePan.delegate = self
        addGestureRecognizer(handlePan)

        pinch.addTarget(self, action: #selector(handlePinch(_:)))
        pinch.delegate = self
        addGestureRecognizer(pinch)
    }

    deinit {
        if scrollDisabledByUs {
            enclosingScrollView()?.isScrollEnabled = true
        }
    }

    override func draw(_ rect: CGRect) {
        guard let context = UIGraphicsGetCurrentContext() else { return }
        TerminalSelectionDrawing.draw(chrome, in: context)
    }

    func presentMenu(at point: CGPoint) {
        guard let editMenu else { return }
        let configuration = UIEditMenuConfiguration(identifier: nil, sourcePoint: point)
        editMenu.presentEditMenu(with: configuration)
    }

    func editMenuInteraction(
        _ interaction: UIEditMenuInteraction,
        menuFor configuration: UIEditMenuConfiguration,
        suggestedActions: [UIMenuElement]
    ) -> UIMenu? {
        var children: [UIMenuElement] = []
        if canCopy {
            children.append(UIAction(title: "Copy", image: UIImage(systemName: "doc.on.doc")) { [weak self] _ in
                self?.onCopy?()
            })
        }
        if canPaste {
            children.append(UIAction(title: "Paste", image: UIImage(systemName: "doc.on.clipboard")) { [weak self] _ in
                self?.onPaste?()
            })
        }
        guard !children.isEmpty else { return nil }
        return UIMenu(children: children)
    }

    func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool {
        gestureRecognizer === pinch || other === pinch
    }

    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldBeRequiredToFailBy other: UIGestureRecognizer
    ) -> Bool {
        // Only make the scroll view wait when the finger is actually on a handle,
        // so a normal drag still scrolls immediately.
        guard gestureRecognizer === handlePan, other.view is UIScrollView else { return false }
        return chrome.handleIsStart(at: gestureRecognizer.location(in: self)) != nil
    }

    override func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
        let point = gestureRecognizer.location(in: self)
        if gestureRecognizer === handlePan {
            return chrome.handleIsStart(at: point) != nil
        }
        if gestureRecognizer === longPress {
            return chrome.handleIsStart(at: point) == nil
        }
        return true
    }

    @objc private func handleTap(_ recognizer: UITapGestureRecognizer) {
        guard recognizer.state == .ended else { return }
        onTap?(recognizer.location(in: self))
    }

    @objc private func handleLongPress(_ recognizer: UILongPressGestureRecognizer) {
        let point = recognizer.location(in: self)
        switch recognizer.state {
        case .began:
            setScrollEnabled(false)
            onWordSelect?(point)
        case .changed:
            onExtend?(point)
        case .ended:
            setScrollEnabled(true)
            onGestureEnded?(point, true, true)
        default:
            setScrollEnabled(true)
            onGestureEnded?(point, true, false)
        }
    }

    @objc private func handleHandlePan(_ recognizer: UIPanGestureRecognizer) {
        let point = recognizer.location(in: self)
        switch recognizer.state {
        case .began:
            draggingStartHandle = chrome.handleIsStart(at: point) ?? true
            setScrollEnabled(false)
            onHandleDrag?(draggingStartHandle, point, 0)
        case .changed:
            onHandleDrag?(draggingStartHandle, point, 1)
        default:
            setScrollEnabled(true)
            onHandleDrag?(draggingStartHandle, point, 2)
        }
    }

    @objc private func handlePinch(_ recognizer: UIPinchGestureRecognizer) {
        switch recognizer.state {
        case .began:
            onPinchBegan?()
        case .changed:
            onPinchChanged?(recognizer.scale)
        default:
            onPinchEnded?()
        }
    }

    private func enclosingScrollView() -> UIScrollView? {
        var view = superview
        while let current = view {
            if let scroll = current as? UIScrollView { return scroll }
            view = current.superview
        }
        return nil
    }

    private func setScrollEnabled(_ enabled: Bool) {
        guard let scroll = enclosingScrollView() else { return }
        if enabled {
            guard scrollDisabledByUs else { return }
            scroll.isScrollEnabled = true
            scrollDisabledByUs = false
        } else if scroll.isScrollEnabled {
            scroll.isScrollEnabled = false
            scrollDisabledByUs = true
        }
    }
}

#elseif os(macOS)

struct TerminalSelectionSurface: NSViewRepresentable {
    var chrome: TerminalSelectionChrome
    var menuToken: Int
    var menuPoint: CGPoint
    var canCopy: Bool
    var canPaste: Bool
    var interactionsEnabled: Bool
    var onTap: (CGPoint) -> Void
    var onWordSelect: (CGPoint) -> Void
    var onDragBegan: (CGPoint) -> Void
    var onExtend: (CGPoint) -> Void
    var onGestureEnded: (_ point: CGPoint, _ dragged: Bool, _ showMenu: Bool) -> Void
    var onHandleDrag: (_ isStart: Bool, _ point: CGPoint, _ phase: Int) -> Void
    var onPinchBegan: () -> Void
    var onPinchChanged: (CGFloat) -> Void
    var onPinchEnded: () -> Void
    var onCopy: () -> Void
    var onPaste: () -> Void

    func makeNSView(context: Context) -> TerminalSelectionNSView {
        TerminalSelectionNSView()
    }

    func updateNSView(_ view: TerminalSelectionNSView, context: Context) {
        view.chrome = chrome
        view.canCopy = canCopy
        view.canPaste = canPaste
        view.interactionsEnabled = interactionsEnabled
        view.onTap = onTap
        view.onWordSelect = onWordSelect
        view.onDragBegan = onDragBegan
        view.onExtend = onExtend
        view.onGestureEnded = onGestureEnded
        view.onHandleDrag = onHandleDrag
        view.onPinchBegan = onPinchBegan
        view.onPinchChanged = onPinchChanged
        view.onPinchEnded = onPinchEnded
        view.onCopy = onCopy
        view.onPaste = onPaste
        if menuToken != view.presentedMenuToken {
            view.presentedMenuToken = menuToken
            if menuToken > 0 {
                view.presentMenu(at: menuPoint)
            }
        }
        view.needsDisplay = true
    }
}

final class TerminalSelectionNSView: NSView {
    var chrome = TerminalSelectionChrome()
    var canCopy = false
    var canPaste = false
    var interactionsEnabled = true
    var presentedMenuToken = 0

    var onTap: ((CGPoint) -> Void)?
    var onWordSelect: ((CGPoint) -> Void)?
    var onDragBegan: ((CGPoint) -> Void)?
    var onExtend: ((CGPoint) -> Void)?
    var onGestureEnded: ((CGPoint, Bool, Bool) -> Void)?
    var onHandleDrag: ((Bool, CGPoint, Int) -> Void)?
    var onPinchBegan: (() -> Void)?
    var onPinchChanged: ((CGFloat) -> Void)?
    var onPinchEnded: (() -> Void)?
    var onCopy: (() -> Void)?
    var onPaste: (() -> Void)?

    private var draggingStartHandle = true
    private var trackingHandle = false
    private var dragMoved = false
    private var pendingDragPoint: CGPoint?
    private var magnifyScale: CGFloat = 1

    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { false }

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    override func draw(_ dirtyRect: NSRect) {
        guard let context = NSGraphicsContext.current?.cgContext else { return }
        TerminalSelectionDrawing.draw(chrome, in: context)
    }

    override func mouseDown(with event: NSEvent) {
        guard interactionsEnabled else { return }
        let point = convert(event.locationInWindow, from: nil)
        if event.clickCount >= 2 {
            pendingDragPoint = nil
            trackingHandle = false
            dragMoved = true
            onWordSelect?(point)
            return
        }
        if let isStart = chrome.handleIsStart(at: point) {
            pendingDragPoint = nil
            trackingHandle = true
            draggingStartHandle = isStart
            dragMoved = true
            onHandleDrag?(isStart, point, 0)
            return
        }
        trackingHandle = false
        dragMoved = false
        pendingDragPoint = point
    }

    override func mouseDragged(with event: NSEvent) {
        guard interactionsEnabled else { return }
        let point = convert(event.locationInWindow, from: nil)
        if let start = pendingDragPoint {
            pendingDragPoint = nil
            dragMoved = true
            onDragBegan?(start)
            onExtend?(point)
            return
        }
        dragMoved = true
        if trackingHandle {
            onHandleDrag?(draggingStartHandle, point, 1)
        } else {
            onExtend?(point)
        }
    }

    override func mouseUp(with event: NSEvent) {
        guard interactionsEnabled else { return }
        let point = convert(event.locationInWindow, from: nil)
        if pendingDragPoint != nil {
            pendingDragPoint = nil
            onTap?(point)
            return
        }
        if trackingHandle {
            onHandleDrag?(draggingStartHandle, point, 2)
            trackingHandle = false
            return
        }
        onGestureEnded?(point, dragMoved, false)
    }

    override func rightMouseDown(with event: NSEvent) {
        guard interactionsEnabled else { return }
        let point = convert(event.locationInWindow, from: nil)
        onTap?(point)
    }

    override func scrollWheel(with event: NSEvent) {
        super.scrollWheel(with: event)
    }

    override func magnify(with event: NSEvent) {
        switch event.phase {
        case .began:
            magnifyScale = 1
            onPinchBegan?()
        case .changed, .stationary:
            magnifyScale *= (1 + event.magnification)
            onPinchChanged?(magnifyScale)
        default:
            onPinchEnded?()
        }
    }

    func presentMenu(at point: CGPoint) {
        let menu = NSMenu()
        if canCopy {
            let item = NSMenuItem(title: "Copy", action: #selector(copyMenu(_:)), keyEquivalent: "c")
            item.target = self
            menu.addItem(item)
        }
        if canPaste {
            let item = NSMenuItem(title: "Paste", action: #selector(pasteMenu(_:)), keyEquivalent: "v")
            item.target = self
            menu.addItem(item)
        }
        guard !menu.items.isEmpty else { return }
        menu.popUp(positioning: nil, at: point, in: self)
    }

    @objc private func copyMenu(_ sender: Any?) {
        onCopy?()
    }

    @objc private func pasteMenu(_ sender: Any?) {
        onPaste?()
    }
}

#endif
