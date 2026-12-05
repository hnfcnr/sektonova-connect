// SektoraConnect: KVKK disclosure and explicit consent shown in the accept window.
// The customer must tick the box before the "Accept" button does anything.
import 'package:flutter/material.dart';

import 'sektora_kvkk_text.dart';

class SektoraKvkkConsent extends StatefulWidget {
  /// Builds the original accept/cancel buttons; [consented] is true once the box is ticked.
  final Widget Function(bool consented) builder;

  const SektoraKvkkConsent({Key? key, required this.builder}) : super(key: key);

  @override
  State<SektoraKvkkConsent> createState() => _SektoraKvkkConsentState();
}

class _SektoraKvkkConsentState extends State<SektoraKvkkConsent> {
  bool _consented = false;

  void _showFullText(BuildContext context) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Aydınlatma ve Açık Rıza Metni'),
        content: SizedBox(
          width: 360,
          child: SingleChildScrollView(child: SelectableText(kSektoraKvkkText)),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(),
            child: const Text('Kapat'),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final small = Theme.of(context).textTheme.bodySmall;
    // The connection manager window has a fixed height (kConnectionManagerWindowSize*):
    // the consent part scrolls, the accept/cancel buttons always stay visible below it.
    return Column(
      mainAxisAlignment: MainAxisAlignment.end,
      mainAxisSize: MainAxisSize.min,
      children: [
        Flexible(
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Sektora destek personeli bu oturumda ekranınızı görebilir ve '
                  'bilgisayarınızı kullanabilir. Bağlantıyı istediğiniz an kesebilirsiniz.',
                  style: small,
                ),
                InkWell(
                  onTap: () => _showFullText(context),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 4),
                    child: Text(
                      'Aydınlatma metnini oku',
                      style: small?.copyWith(
                        color: Theme.of(context).colorScheme.primary,
                        decoration: TextDecoration.underline,
                      ),
                    ),
                  ),
                ),
                CheckboxListTile(
                  dense: true,
                  visualDensity: VisualDensity.compact,
                  contentPadding: EdgeInsets.zero,
                  controlAffinity: ListTileControlAffinity.leading,
                  value: _consented,
                  onChanged: (v) => setState(() => _consented = v ?? false),
                  title: Text(
                    'Metni okudum, bu oturuma açık rızamla izin veriyorum.',
                    style: small,
                  ),
                ),
              ],
            ),
          ),
        ),
        widget.builder(_consented),
      ],
    );
  }
}
