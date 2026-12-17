A 4B model I fine-tuned writes Kubernetes kernel security policies that work 91.6% of the time. Qwen3.5-397B, about 100 times larger and given four worked examples, gets 63.4%.

This is TetraScribe. You describe what to stop in plain words, in any of 13 languages, and it writes the Tetragon runtime-security policy. A verifier then checks that policy five ways and reads it back in plain English before anyone applies it.

Why it matters: these policies run in the kernel and can kill processes. One wrong path prefix takes production down.

How I built it: Adaption's Adapt, translate and Invent produced most of the 16,204 training rows from 2,950 verified seeds, a checking gate filtered every row, and Adaption's AutoScientist fine-tuned Qwen3.5 at 2B, 4B and 9B. The models and data are published on Hugging Face and Kaggle, and a public Kaggle notebook re-scores every output and runs the model on a free CPU.

What I found:
- "Work" means the policy is run, not judged: it validates against the real schema, uses real kernel hooks and gives the right verdict on replayed events. The release passes 829 of 905 frozen test requests.
- Most of the 397B's gap is refusals: it turns down 29% of valid requests. On 100 requests written blind for the latest version the two tie at 61, and when my model gets the verifier's findings for one retry it reaches 77.
- Trained on five languages, the previous version already scored 94.3% on eight it had never seen (Telugu, Marathi, Kannada, Malayalam, Gujarati, French, German, Portuguese). The release, trained on all thirteen, scores 98.3%. The 397B: 54.1%.
- The training platform's own judge ranked my first 2B, 4B and 9B runs in exactly the reverse order of how often their policies work (43.4%, 62.3%, 93.6%). I had written the release rule down before training, so the judge's favourite did not ship.
- Where it still loses: it refuses too rarely. On the newest blind set it refuses 11 of the 30 requests it should, where the 397B refuses 29. And on 60 older requests written blind to my data, the 397B leads, 60% to 48%. Both are in the published results.

Everything is open and free to rerun: the models, the data, nine frozen test sets, every raw output, an evaluation that runs on free GitHub runners with no GPU, and a 2B version (84.8%) that runs entirely in your browser.

Try it in your browser: https://joelprince2601.github.io/tetrascribe/run.html
Code and results: https://github.com/joelprince2601/tetrascribe
Model: https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b
Rerun it on Kaggle: https://www.kaggle.com/code/joelprince1/tetrascribe-reproduce-and-run-on-cpu

#Kubernetes #eBPF #RuntimeSecurity #FineTuning #OpenSource
