import SwiftUI

#if canImport(SwiftUICore)
/// В SDK macOS `@State` — макрос из плагина SwiftUIMacros, которого нет в Command Line Tools
/// (только Xcode). Сам `State<Value>` остаётся обычным property wrapper'ом, поэтому
/// используем его через typealias без прямого `import SwiftUICore`.
typealias LocalState<Value> = SwiftUICore.State<Value>
#else
typealias LocalState<Value> = SwiftUI.State<Value>
#endif
