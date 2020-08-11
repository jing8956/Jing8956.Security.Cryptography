namespace Jing8956.Security.Cryptography

open System

[<Sealed>]
type Adler32() as this = 
    inherit System.Security.Cryptography.HashAlgorithm()

    [<Literal>] static let DefaultA = 1UL
    [<Literal>] static let DefaultB = 0UL
    [<Literal>] static let HashSizeBits = 32
    [<Literal>] static let HashSizeBytes = 4

#if NET5_0 || NETSTANDARD2_1
    static let AppendHash (a:byref<uint64>) (b:byref<uint64>) (source:ReadOnlySpan<byte>) =
#else
    static let AppendHash (a:byref<uint64>) (b:byref<uint64>) (source:#seq<byte>) =
#endif
        for item in source do
            a <- a + uint64 item
            b <- b + a
        a <- a % 65521UL
        b <- b % 65521UL
    static let FinalizeHash a b = 
        uint32 (b <<< 16 ||| a)

    let mutable a = DefaultA
    let mutable b = DefaultB

    do this.HashSizeValue <- HashSizeBits

#if NET5_0 || NETSTANDARD2_1
    override _.HashCore(source) = AppendHash &a &b source
    override this.HashCore(array, offset, count) = this.HashCore(new ReadOnlySpan<byte>(array,offset,count))
#else
    override _.HashCore(array, offset, count) = 
        AppendHash &a &b (seq{ for i in offset .. (offset + count - 1) -> array.[i] })
#endif


    override _.HashFinal() = 
        (a, b) ||> FinalizeHash |> BitConverter.GetBytes
    override _.Initialize() = 
        a <- DefaultA
        b <- DefaultB

    static member Create() = new Adler32()
#if NET5_0 || NETSTANDARD2_1
    static member private OneShotHashData (source:ReadOnlySpan<byte>) =
#else
    static member private OneShotHashData (source:#seq<byte>) =
#endif
        let mutable a = DefaultA
        let mutable b = DefaultB  
        AppendHash &a &b source
        FinalizeHash a b
    static member HashData(source:byte[]) = 
        if source = null then nullArg "source"
#if NET5_0 || NETSTANDARD2_1
        let source = new ReadOnlySpan<byte>(source)
#endif
        Adler32.OneShotHashData source


#if NET5_0 || NETSTANDARD2_1 
    static member HashData(source:ReadOnlySpan<byte>) = Adler32.OneShotHashData source
    static member HashData(source:ReadOnlySpan<byte>, destination:Span<byte>) = 
        let mutable bytesWritten = 0
        if Adler32.TryHashData(source,destination,&bytesWritten) then
            bytesWritten
        else
            invalidArg (nameof destination) "Destination too short."
    static member TryHashData(source:ReadOnlySpan<byte>, destination:Span<byte>, bytesWritten:outref<int>) = 
        if destination.Length < HashSizeBytes then
            bytesWritten <- 0
            false
        else
            let hash = (Adler32.OneShotHashData source) |> BitConverter.GetBytes
            hash.CopyTo destination
            bytesWritten <- HashSizeBytes
            true
#endif

